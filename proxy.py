from mitmproxy import http, ctx
import requests
import time
import json
import logging
import re

# 获取 mitmproxy logger（推荐方式）
logging.basicConfig(level=logging.INFO,
                    format="[%(asctime)s] %(message)s",
                    datefmt="%H:%M:%S")
logger = logging.getLogger("mitmproxy")

# ============================================
# 配置：可扩展多个域名、多个路径
# ============================================
TARGET_DOMAINS = ["httpbin.org", ]  # 可以添加更多域名
TARGET_PATH_PREFIXES = [
    "/"
]
ALLOWED_METHODS = ["GET", "POST", "PUT", "DELETE"]  # 请求/响应方式

REFRESH_FAILURE_CODES = [401, 403]  # 只要返回这些才刷新 token


# ================================
# Token 管理器 负责获取 / 刷新token，并且维护过期时间
# ================================
class TokenManager:
    def __init__(self):
        self.token = None  # 缓存当前的token
        self.expire_time = 0  # 当前token过期时间
        # 支持多个登录 URL，不写死
        self.login_endpoints = [
            # 示例，可添加你的业务 API
            # {"url": "https://site1.com/api/login", "type": "json"},
            # {"url": "http://127.0.0.1:8000/login", "type": "get"},
            {
                "url": "https://httpbin.org/cookies/set/token/new_login_token_123",
                "type": "get"
            }
        ]

        self.username = "test"  # 用户名
        self.password = "123"  # 密码

    # 判断 token是否需要刷新，如果token 为空 或者 token已经过期，那么返回true
    def need_refresh(self):
        return (self.token is None) or (time.time() >= self.expire_time)

    # 解析cookie,获取cookie
    def update_token_from_response(self, response):
        set_cookie = response.headers.get("Set-Cookie")
        logger.info(f"[DEBUG] set_token: {set_cookie}")

        if not set_cookie:
            logger.error(f"❌ 没有解析到 Cookie,set_token为空")
            return False

        # 你可以根据真实情况解析出关键 cookie 名（如 gitee-session-n）
        # self.token = self.extract_token(set_token)
        # self.expire_time = time.time() + 3600
        match = re.search(r"token=([^;]+)", set_cookie)
        if match:
            token_value = match.group(1)
            self.token = f"token={token_value}"
            self.expire_time = time.time() + 3600  # 1小时有效
            logger.info(f"🍪 Token 更新成功: {self.token}")
            return True
        #
        # if not self.token:
        #     logger.warning("⚠️ Set-Cookie 中未找到 token值")
        #     return False
        logger.warning("⚠️ 无法从 Set-Cookie 中提取 token")
        return False

    # 刷新token，向网站B发送登录请求
    def refresh_token(self):
        logger.info("🔄 尝试刷新 token...")

        if not self.login_endpoints:
            logger.error("❌ 没有配置 login URL，无法刷新 token")
            return False

        no_proxy = {"http": None, "https": None}

        for item in self.login_endpoints:
            logger.info("item: {}".format(item))
            url = item["url"]
            logger.info("url: {}".format(url))
            data_type = item.get("type", "get")
            logger.info("data_type: {}".format(data_type))

            try:
                if data_type == "get":
                    resp = requests.get(url, proxies=no_proxy, allow_redirects=False)
                elif data_type == "json":
                    resp = requests.post(url, json={
                        "username": self.username,
                        "password": self.password
                    }, proxies=no_proxy)
                elif data_type == "form":
                    resp = requests.post(url, data={
                        "username": self.username,
                        "password": self.password
                    }, proxies=no_proxy)
                else:
                    # 默认使用 GET
                    resp = requests.get(url, proxies=no_proxy, allow_redirects=False)

                resp.raise_for_status()
                logger.info(f"resp.headers:{resp.headers}")
                # 通过登录返回Set-Cookie
                if self.update_token_from_response(resp):
                    logger.info("✅ Token 刷新成功！")
                    return True
            except Exception as e:
                logger.error(f"❌ 刷新失败：{e}")
        logger.error("❌ 所有刷新接口均失败")
        return False

    # 从字符串里面提取token
    def extract_token(self, cookie_str):
        parts = cookie_str.split(";")
        for p in parts:
            p = p.strip()
            if p.startswith("token="):
                return p.split("=", 1)[1]
        return None


# ================================
# mitmproxy 插件 拦截A的请求 B的响应，自动注入与刷新token
# ================================
class TokenProxyAddon:
    def __init__(self):
        self.tm = TokenManager()  # token管理器对象

    # ==================================================
    # 过滤逻辑
    # ==================================================
    # 判断是否是目标域名
    def match_domain(self, host):
        return any(d in host for d in TARGET_DOMAINS)

    # 判断是否是需要处理的路径
    def match_path(self, path):
        return any(path.startswith(p) for p in TARGET_PATH_PREFIXES)

    # 判断是否是你需要处理的请求
    def is_valid_request(self, flow):
        req = flow.request
        return (
                self.match_domain(req.host)
                and self.match_path(req.path)
                and req.method in ALLOWED_METHODS
        )

    # 判断是否需要处理的响应
    def is_valid_response(self, flow):
        return self.is_valid_request(flow)

    # ==================================================
    # request(self, flow): 拦截网站A → 网站B 的请求
    # ==================================================
    def request(self, flow: http.HTTPFlow):

        # 非特定请求，忽略
        if not self.is_valid_request(flow):
            logger.info(f"非目标请求，忽略->{flow.request.pretty_url}")
            return
        logger.info("===================request begin===================")
        # token有效
        if self.tm.token:
            flow.request.headers["Cookie"] = self.tm.token
            logger.info(f"👉 已注入 Cookie: {self.tm.token}")
        # token为空
        else:
            logger.warning("❌ token 为空，跳过注入")
        logger.info("=================request end====================")

    # ==================================================
    # response(self, flow): 拦截网站 B → 客户端 的响应
    # ==================================================应
    def response(self, flow: http.HTTPFlow):
        logger.info("=================reponse begin====================")
        # 只接受来自B的响应（否则不处理）
        if not self.is_valid_response(flow):
            logger.error(f"非目标响应，忽略->{flow.request.pretty_url}")
            return
        resp = flow.response
        # 如果响应里有新的 Set-Cookie → 动态更新
        # 有新的 Set-Cookie
        if "Set-Cookie" in resp.headers:
            logger.info("📥 检测到新的 Set-Cookie → 更新缓存")
            # todo 更新token的逻辑有问题
            self.tm.update_token_from_response(resp)

        # 遇到401 或者 403 检查是否触发刷新 token
        if resp.status_code in REFRESH_FAILURE_CODES:
            logger.warning(f"⚠️ token:{resp.status_code} 失效，准备刷新Token")

            # 刷新失败 → 返回原数据
            if not self.tm.refresh_token():
                logger.error("❌ 刷新失败，仍返回原响应")
                return

            # 刷新成功 → 重放请求
            logger.info(f"🔁 重新发送请求：{flow.request.url}")

            # 新建一个请求头，注入cookie
            new_req = flow.request.copy()
            new_req.headers["Cookie"] = self.tm.token

            # 此时A对B的请求失败，代理对B再次进行请求
            r = requests.request(
                new_req.method,
                new_req.pretty_url,
                headers=dict(new_req.headers),
                data=new_req.raw_content
            )
            # 获取B的相应，同时封装给A
            flow.response = http.Response.make(
                r.status_code,
                r.content,
                r.headers
            )
            logger.info("✅ 修复 token 完成，响应已返回给 A")
            logger.info("=================response end====================")


addons = [TokenProxyAddon()]
