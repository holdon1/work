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
TARGET_DOMAINS = ["vue.ruoyi.vip"]  # 可以添加更多域名
TARGET_PATH_PREFIXES = ["/"]  # 需要处理的路径前缀
ALLOWED_METHODS = ["GET", "POST", "PUT", "DELETE"]
REFRESH_FAILURE_CODES = [401, 403]  # 返回这些状态码时触发刷新
COOKIE_NAME = "ADMIN-TOKEN"  # 如果以后用 Cookie，可以保留
COOKIE_TTL = 3600  # 1 小时过期（给 Cookie / token 使用）


# ================================
# TokenManager: 管理 token + 自动刷新 + 获取验证码
# ================================
class TokenManager:
    def __init__(self):
        self.token_value = None  # 纯 token 字符串（不带 Bearer）
        self.token_header = None  # "Bearer xxx" 形式
        self.expire_time = 0  # 过期时间戳

        # 支持多个登录 URL
        self.login_endpoints = [
            {"url": "https://vue.ruoyi.vip/prod-api/login", "type": "json"}
        ]

        self.username = "admin"  # 用户名
        self.password = "admin123"  # 密码

        # 启动时执行一次自动登录
        # self.login()

    # ---------- 公共工具 ----------
    def _get_base_url_from_login(self):
        """
        https://vue.ruoyi.vip/prod-api/login -> https://vue.ruoyi.vip/prod-api
        """
        if not self.login_endpoints:
            return None
        login_url = self.login_endpoints[0]["url"]
        logger.info(f"[DEBUG] login_url: {login_url}")
        return login_url.rsplit("/", 1)[0]

    def login(self):
        """
        正确的 RuoYi 登录逻辑：
        1. 调用 captchaImage -> 得到 uuid 和 img_base64
        2. 人工输入验证码 code
        3. 携带 username/password/code/uuid 登录
        4. 返回 token
        """
        logger.info("⚡ [Token] 开始登录 RuoYi ...")

        login_url = self.login_endpoints[0]["url"]

        base_url = self._get_base_url_from_login()
        logger.info(f"原始请求，base_url: {base_url}")

        captcha_url = f"{base_url}/captchaImage"
        logger.info(f"获取验证码图像，captcha_url: {captcha_url}")

        if not base_url:
            logger.error("❌ 无法推导 base_url")
            return False
        no_proxy = {"http": None, "https": None}
        # 1) 获取验证码
        try:
            resp = requests.get(captcha_url, timeout=8, proxies=no_proxy)
            data = resp.json()
            logger.info(f"访问 captcha_url 返回的数据：{data}")
            uuid = data.get("uuid")
            img64 = data.get("img")
            logger.info(f"img64: {img64}")

            if not uuid or not img64:
                logger.error(f"❌ 获取验证码失败：{data}")
                return False

            logger.info(f"[+] Captcha UUID = {uuid}")

        except Exception as e:
            logger.error(f"❌ 请求验证码接口异常: {e}")
            return False

        # 2) 弹出验证码（可选）并手工输入验证码
        try:
            import base64
            from PIL import Image
            from io import BytesIO

            if "," in img64:
                b64_part = img64.split(",", 1)[1]
            else:
                b64_part = img64
            img_bytes = base64.b64decode(b64_part)
            img = Image.open(BytesIO(img_bytes))
            img.show()
        except Exception as e:
            logger.warning(f"⚠️ 验证码图片显示失败: {e}")

        # 手动输入验证码
        code = input("请输入验证码（与图片一致）：").strip()

        # 3) 登录
        payload = {
            "username": self.username,
            "password": self.password,
            "code": code,
            "uuid": uuid
        }

        logger.info(f"登录 URL: {login_url}")
        logger.info(f"Payload: {payload}")
        # 尝试登录
        try:
            resp = requests.post(login_url, json=payload, timeout=120, proxies=no_proxy)
            data = resp.json()
            logger.info(f"登录响应: {data}")
        except Exception as e:
            logger.error(f"❌ 登录接口异常: {e}")
            return False

        # 4) 处理登录响应
        if data.get("code") != 200:
            logger.error(f"❌ 登录失败: {data.get('msg')}")
            return False

        token = data.get("token")
        if not token:
            logger.error("❌ 登录未返回 token")
            return False
        logger.info(f"获取token：{token}")
        # 保存 token
        self.token_value = token  # 字符串
        self.token_header = f"Bearer {token}"  # ⬅⬅⬅ 关键
        self.expire_time = time.time() + 3600  # token 1 小时有效
        logger.info(f"🎉 登录成功！Token={self.token_value[:20]}...")
        return True

    def ensure_token(self):
        """
        如果 token 不存在或者已经过期，则重新登录
        """
        now = time.time()
        if (self.token_value is None) or (now >= self.expire_time):
            logger.warning("⚠️ 当前 token 为空或已过期，自动重新登录 ...")
            return self.login()
        return True


    # ---------- 从响应中解析 token / cookie ----------

    def update_cookie_from_response(self, response):
        """
        当前 RuoYi 主要是走 token，这里基本用不到。
        先保留一个空实现，避免误用 Cookie 逻辑干扰调试。
        """
        set_cookie = response.headers.get("Set-Cookie", "")
        logger.info(f"[DEBUG] Set-Cookie: {set_cookie}")

        # 这里不再去解析 cookie，直接返回 False 表示“未更新”
        return False

    def update_token_from_response(self, response):
        """
        从 RuoYi 登录接口的 JSON 响应中提取 token 并更新缓存
        响应一般类似：
        {"code":200,"msg":"操作成功","token":"xxxxxx"}
        """
        try:
            data = response.json()
        except Exception as e:
            logger.error(f"❌ 无法解析 JSON: {e}")
            return False

        code = data.get("code")
        if code != 200:
            logger.error(f"❌ 登录返回 code={code}，msg={data.get('msg')}")
            return False

        token_value = data.get("token")
        if not token_value:
            logger.error("❌ 登录成功但未返回 token 字段")
            return False

        # 保存原始 token + 带 Bearer 的头
        self.token_value = token_value
        self.token_header = f"Bearer {token_value}"
        self.expire_time = time.time() + COOKIE_TTL  # 简单按 1 小时有效

        logger.info(f"🍪 Token 更新成功: {self.token_header}")
        return True

    # ---------- 刷新 token ----------
    def refresh_token(self):
        """
        主动重新登录 → 刷新 token
        （逻辑与 login 类似，只是给 401/403 场景调用）
        """
        logger.warning("🔄 Token 失效，准备重新登录刷新 token（需要你重新输入验证码）...")
        return self.login()




# ================================
# TokenProxyAddon： 负责拦截 / 注入 / 刷新 / 重放
# ================================
class TokenProxyAddon:
    def __init__(self):
        self.tm = TokenManager()  # token 管理器对象

    # ==================================================
    # 拦截条件
    # ==================================================
    def match_domain(self, host):
        return any(d in host for d in TARGET_DOMAINS)

    def match_path(self, path):
        return any(path.startswith(p) for p in TARGET_PATH_PREFIXES)

    def is_valid_request(self, flow):
        req = flow.request
        return (
                self.match_domain(req.host)
                and self.match_path(req.path)
                and req.method in ALLOWED_METHODS
        )

    def is_valid_response(self, flow):
        return self.is_valid_request(flow)

    # ==================================================
    # 请求阶段：注入 Authorization / 自动改写登录
    # ==================================================
    def request(self, flow: http.HTTPFlow):

        if not self.is_valid_request(flow):
            logger.info(f"非目标请求，忽略 -> {flow.request.pretty_url}")
            return

        logger.info("=================== request begin ===================")
        url = flow.request.pretty_url

        # # 2. 确保有可用 token（内部可能会触发一次登录流程，需要你在控制台输入验证码）
        ok = self.tm.ensure_token()
        if not ok or not self.tm.token_header:
            logger.warning("⚠️ 无法获取有效 Token，本次请求不注入 Authorization")
            logger.info("=================== request end ===================")
            return

        # 3. 给所有目标请求统一加上 Authorization 头
        flow.request.headers["Authorization"] = self.tm.token_header
        logger.info(f"🔑 已注入 Token → {url}")
        logger.info("=================== request end ===================")

    # ==================================================
    # 响应阶段：401/403 时自动刷新 + 重放
    # ==================================================
    def response(self, flow: http.HTTPFlow):
        logger.info("=================== response begin ===================")

        # 1. 过滤非目标响应
        if not self.is_valid_response(flow):
            logger.warning(f"⏩ 忽略非目标响应 → {flow.request.pretty_url}")
            return

        resp = flow.response

        # 2. 如果不是 401/403，直接放行（必要的话可以在这里解析 login 响应）
        if resp.status_code not in REFRESH_FAILURE_CODES:
            # 如果你想兼容「前端自己调 /login」这种情况，也可以在这里顺便更新一次 token：
            # if flow.request.path.endswith("/login"):
            #     self.tm.update_token_from_response(resp)
            logger.info(f"✅ 正常响应（status={resp.status_code}），无需处理")
            logger.info("=================== response end ===================")
            return

        # 3. 处理 401/403 → token 失效
        logger.warning(f"⚠️ 检测到 {resp.status_code} → Token 失效，准备刷新并重放请求")

        # 3.1 刷新 token（内部会走验证码 + 登录，你需要在控制台输入验证码）
        if not self.tm.refresh_token():
            logger.error("❌ 自动刷新 token 失败 → 不重放请求，直接返回原响应给前端")
            logger.info("=================== response end ===================")
            return

        logger.info("🎉 Token 刷新成功，准备重放原请求")

        # 4. 构造新的请求（带最新 Authorization），用 requests 直连后端重放
        new_req = flow.request.copy()
        if self.tm.token_header:
            new_req.headers["Authorization"] = self.tm.token_header

        # 原始 body
        raw_body = new_req.raw_content or b""
        content_type = new_req.headers.get("Content-Type", "")
        is_json = "json" in content_type.lower()

        # 一定要禁用代理，避免请求再被 mitmproxy 拦截导致递归
        no_proxy = {"http": None, "https": None}

        try:
            # 过滤掉一些不适合直发的头
            fwd_headers = dict(new_req.headers)
            fwd_headers.pop("Host", None)
            fwd_headers.pop("Content-Length", None)
            fwd_headers.pop("Accept-Encoding", None)
            fwd_headers.pop("Connection", None)

            if is_json and raw_body:
                json_body = json.loads(raw_body.decode())
                r = requests.request(
                    new_req.method,
                    new_req.pretty_url,
                    headers=fwd_headers,
                    json=json_body,
                    proxies=no_proxy,
                    timeout=10
                )
            else:
                r = requests.request(
                    new_req.method,
                    new_req.pretty_url,
                    headers=fwd_headers,
                    data=raw_body,
                    proxies=no_proxy,
                    timeout=10
                )

        except Exception as e:
            logger.error(f"❌ 重放请求失败: {e}")
            logger.info("=================== response end ===================")
            return

        # 5. 用重放结果覆盖原响应，返回给前端
        cleaned_headers = dict(r.headers)
        cleaned_headers.pop("Transfer-Encoding", None)  # 必须移除，否则浏览器可能挂住

        flow.response = http.Response.make(
            r.status_code,
            r.content,
            cleaned_headers,
        )

        logger.info(f"✅ Token 失效已修复，重放后的响应已返回给前端（status={r.status_code}）")
        logger.info("=================== response end ===================")


addons = [TokenProxyAddon()]
