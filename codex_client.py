"""OpenAI / Codex OAuth 协议客户端（纯 requests 实现）。

流程（与 sub2api backend/internal/pkg/openai/oauth.go + 抓包一致）：
  1. GET  /oauth/authorize            -> 302 设置 oai-did / auth-session-minimized 等 cookie
  2. POST /api/accounts/authorize/continue   {username}            + openai-sentinel-token
  3. POST /api/accounts/password/verify      {password}           + openai-sentinel-token
  4. POST /api/accounts/mfa/issue_challenge  {id,type:"totp"}     (无需 sentinel)
  5. POST /api/accounts/mfa/verify           {id,type:"totp",code}+ openai-sentinel-token
  6. POST /api/accounts/workspace/select     {workspace_id}       -> continue_url 带 code
  7. POST /oauth/token  (authorization_code + PKCE code_verifier) -> access/refresh/id token
     POST /oauth/token  (refresh_token, scope=openid profile email) -> 刷新
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, quote, urlparse

import requests

try:  # Chrome TLS 指纹伪装（curl_cffi 不可用时回退原生 requests）
    from curl_cffi import requests as _cffi_requests
    _HAS_CFFI = True
except ImportError:  # pragma: no cover
    _cffi_requests = None  # type: ignore[assignment]
    _HAS_CFFI = False


def _new_session():
    """创建带 Chrome TLS 指纹的会话；无 curl_cffi 时退回原生 requests。"""
    if _HAS_CFFI:
        sess = _cffi_requests.Session(impersonate="chrome")
        sess.trust_env = False
        return sess
    sess = requests.Session()
    sess.trust_env = False
    return sess


CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
AUTHORIZE_URL = "https://auth.openai.com/oauth/authorize"
TOKEN_URL = "https://auth.openai.com/oauth/token"
REDIRECT_URI = "http://localhost:1455/auth/callback"
SCOPES = "openid profile email offline_access"
REFRESH_SCOPES = "openid profile email"
SENTINEL_URL = "https://sentinel.openai.com/backend-api/sentinel/req"
SENTINEL_REQ_TOKEN = "gAAAAAC"
SDK_JS_URL = "https://sentinel.openai.com/backend-api/sentinel/sdk.js"

UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"
)


class AuthError(Exception):
    def __init__(self, message: str, *, status: int = 0, code: str = "", step: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code
        self.step = step

    def to_dict(self) -> dict[str, Any]:
        return {"step": self.step, "status": self.status, "code": self.code, "message": str(self)}


# --------------------------------------------------------------------------
# PKCE helpers (对齐 sub2api: verifier = 64 随机字节 hex, challenge = base64url(sha256))
# --------------------------------------------------------------------------
def gen_code_verifier() -> str:
    return secrets.token_hex(64)


def gen_code_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def gen_state() -> str:
    return secrets.token_hex(32)


def build_authorize_url(state: str, challenge: str, redirect_uri: str = REDIRECT_URI) -> str:
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": redirect_uri,
        "scope": SCOPES,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
    }
    return AUTHORIZE_URL + "?" + "&".join(f"{k}={quote(str(v), safe='')}" for k, v in params.items())


# --------------------------------------------------------------------------
# Sentinel token 生成
# --------------------------------------------------------------------------
def _fnv1a_32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 2246822507) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 3266489909) & 0xFFFFFFFF
    h ^= h >> 16
    return h


def solve_pow(seed: str, difficulty: str, max_attempts: int = 500000) -> str:
    """SDK 的 proof-of-work: 返回 f"{i}~S" 满足 fnv1a(seed+str(i)) 前缀 <= difficulty。"""
    n = len(difficulty)
    for i in range(max_attempts):
        if f"{_fnv1a_32((seed + str(i)).encode()):08x}"[:n] <= difficulty:
            return f"{i}~S"
    raise AuthError("proof-of-work 求解失败", step="sentinel")


def build_requirements_payload(did: str, lang: str = "en-US") -> str:
    """模拟 SDK 的 getConfig() 生成的 requirements 包（gAAAAAC + base64(json)）。"""
    now = time.localtime()
    date_str = time.strftime("%a %b %d %Y %H:%M:%S", now) + " GMT+0800 (China Standard Time)"
    cfg = [
        3200, date_str, 4395630592, 35, UA, SDK_JS_URL, None,
        lang, f"{lang},en", 52, "connection\u2212[object NetworkInformation]",
        "location", "onchange", round(3428.2, 1), did, "", 16,
        int(time.time() * 1000), 0, 0, 0, 0, 0, 0, 0,
    ]
    raw = json.dumps(cfg, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return SENTINEL_REQ_TOKEN + base64.b64encode(raw).decode() + "~S"


@dataclass
class SentinelProvider:
    """获取 openai-sentinel-token。

    默认走纯协议：requirements 包 -> /sentinel/req -> 解 proof-of-work。
    如果服务端要求 turnstile/so（或纯协议被拒），支持传入一个外部回调
    `external_solver(flow) -> dict` 返回完整 token 字典。
    """

    proxy: Optional[str] = None
    timeout: float = 30.0
    external_solver: Optional[Callable[[str], Optional[dict]]] = None
    last_requirements: Optional[dict] = None

    def get(self, flow: str, did: str, lang: str = "en-US") -> dict[str, Any]:
        p = build_requirements_payload(did, lang)
        sess = _new_session()
        if self.proxy:
            sess.proxies = {"http": self.proxy, "https": self.proxy}
        headers = {
            "user-agent": UA,
            "content-type": "text/plain;charset=UTF-8",
            "origin": "https://sentinel.openai.com",
            "referer": "https://auth.openai.com/",
            "accept": "*/*",
        }
        body = {"p": p, "id": did, "flow": flow}
        try:
            resp = sess.post(SENTINEL_URL, data=json.dumps(body), headers=headers, timeout=self.timeout)
            resp.raise_for_status()
            data = resp.json()
        except Exception as exc:  # noqa: BLE001
            raise AuthError(f"sentinel/req 请求失败: {exc}", step="sentinel") from exc

        self.last_requirements = data
        token = data.get("token")
        if not token:
            raise AuthError(f"sentinel/req 未返回 token: {str(data)[:200]}", step="sentinel")
        pow_info = data.get("proofofwork") or {}
        if not pow_info.get("required"):
            return {"p": p, "c": token, "id": did, "flow": flow}
        ans = solve_pow(pow_info["seed"], pow_info["difficulty"])
        return {
            "p": p,
            "t": base64.b64encode(ans.encode()).decode(),
            "c": token,
            "id": did,
            "flow": flow,
        }


# --------------------------------------------------------------------------
# ID token 解析
# --------------------------------------------------------------------------
def decode_jwt_payload(jwt_token: str) -> dict[str, Any]:
    parts = jwt_token.split(".")
    if len(parts) != 3:
        raise ValueError("invalid JWT format")
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def extract_user_info(id_token: str, access_token: str = "") -> dict[str, Any]:
    info: dict[str, Any] = {
        "email": "", "name": "", "chatgpt_account_id": "", "chatgpt_user_id": "",
        "user_id": "", "plan_type": "", "organization_id": "", "organizations": [],
        "exp": 0, "iat": 0,
    }
    try:
        claims = decode_jwt_payload(id_token)
        auth = claims.get("https://api.openai.com/auth") or {}
        info["email"] = claims.get("email", "")
        info["name"] = claims.get("name", "")
        info["exp"] = claims.get("exp", 0)
        info["iat"] = claims.get("iat", 0)
        info["chatgpt_account_id"] = auth.get("chatgpt_account_id", "")
        info["chatgpt_user_id"] = auth.get("chatgpt_user_id", "")
        info["user_id"] = auth.get("user_id", auth.get("chatgpt_user_id", ""))
        info["plan_type"] = auth.get("chatgpt_plan_type", "")
        orgs = auth.get("organizations") or []
        info["organizations"] = orgs
        for org in orgs:
            if org.get("is_default"):
                info["organization_id"] = org.get("id", "")
                break
        if not info["organization_id"] and orgs:
            info["organization_id"] = orgs[0].get("id", "")
    except Exception:  # noqa: BLE001
        pass
    if access_token and not info["plan_type"]:
        try:
            ac = decode_jwt_payload(access_token)
            a = ac.get("https://api.openai.com/auth") or {}
            info["plan_type"] = a.get("chatgpt_plan_type", "")
            info["chatgpt_account_id"] = info["chatgpt_account_id"] or a.get("chatgpt_account_id", "")
        except Exception:  # noqa: BLE001
            pass
    return info


# --------------------------------------------------------------------------
# 授权流程
# --------------------------------------------------------------------------
@dataclass
class LoginProgress:
    stage: str = "init"
    message: str = ""


@dataclass
class AuthResult:
    access_token: str
    refresh_token: str
    id_token: str
    expires_in: int = 0
    token_type: str = "Bearer"
    scope: str = ""
    user: dict[str, Any] = field(default_factory=dict)
    raw: dict[str, Any] = field(default_factory=dict)

    def to_export(self) -> dict[str, Any]:
        """sub2api ImportCodexSession 可接受的 JSON 格式（扁平 + tokens 嵌套均兼容）。"""
        u = self.user
        return {
            "email": u.get("email", ""),
            "name": u.get("name", ""),
            "platform": "openai",
            "account_id": u.get("chatgpt_account_id", ""),
            "chatgpt_account_id": u.get("chatgpt_account_id", ""),
            "chatgpt_user_id": u.get("chatgpt_user_id", ""),
            "user_id": u.get("user_id", ""),
            "plan_type": u.get("plan_type", ""),
            "organization_id": u.get("organization_id", ""),
            "access_token": self.access_token,
            "refresh_token": self.refresh_token,
            "id_token": self.id_token,
            "expires_in": self.expires_in,
            "token_type": self.token_type,
            "scope": self.scope,
            "exp": u.get("exp", 0),
        }


class CodexAuthClient:
    def __init__(self, proxy: Optional[str] = None, timeout: float = 30.0,
                 sentinel: Optional[SentinelProvider] = None,
                 log: Optional[Callable[[str], None]] = None):
        self.session = _new_session()
        self.timeout = timeout
        self.proxy = proxy
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.session.headers.update({
            "user-agent": UA,
            "accept-language": "en-US,en;q=0.9",
            "sec-ch-ua": '"Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99"',
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"macOS"',
        })
        self.sentinel = sentinel or SentinelProvider(proxy=proxy, timeout=timeout)
        self.log = log or (lambda _m: None)
        self.verifier = gen_code_verifier()
        self.state = gen_state()
        self.nav_id = str(uuid.uuid4())
        self.did = ""
        self.auth_session: dict[str, Any] = {}
        self.mfa_factor_id: str = ""
        self.mfa_factors: list[dict[str, Any]] = []
        self._mfa_candidates: list[str] = []
        self.workspaces: list[dict[str, Any]] = []
        self._last_page_type = ""
        self.code: str = ""
        self.continue_url: str = ""
        self.egress_ip: str = ""

    # -- 内部工具 ------------------------------------------------------------
    def _api_headers(self, sentinel_flow: Optional[str] = None, accept: str = "application/json") -> dict[str, str]:
        headers = {
            "accept": accept,
            "content-type": "application/json",
            "origin": "https://auth.openai.com",
            "referer": "https://auth.openai.com/",
            "oai-device-id": self.did,
            "x-openai-document-navigation-id": self.nav_id,
            "sec-fetch-dest": "empty",
            "sec-fetch-mode": "cors",
            "sec-fetch-site": "same-origin",
        }
        if sentinel_flow:
            tok = self.sentinel.get(sentinel_flow, self.did or str(uuid.uuid4()))
            headers["openai-sentinel-token"] = json.dumps(tok, separators=(",", ":"))
        return headers

    @staticmethod
    def _parse(resp: requests.Response, step: str) -> dict[str, Any]:
        ct = resp.headers.get("content-type", "")
        if "json" in ct:
            data = resp.json()
        else:
            try:
                data = resp.json()
            except Exception:  # noqa: BLE001
                data = {"raw": resp.text[:2000]}
        if resp.status_code >= 400:
            err = data.get("error") if isinstance(data, dict) else None
            if isinstance(err, dict):
                raise AuthError(err.get("message", "请求失败"), status=resp.status_code,
                                code=err.get("code", "") or "", step=step)
            if isinstance(data, dict) and data.get("message"):
                raise AuthError(str(data.get("message")), status=resp.status_code,
                                code=str(data.get("code", "") or ""), step=step)
            raise AuthError(f"HTTP {resp.status_code}: {resp.text[:300]}", status=resp.status_code, step=step)
        return data

    # -- 步骤 ---------------------------------------------------------------
    def start(self) -> str:
        """第 1 步：生成授权链接并访问，拿到会话 cookie / oai-did。"""
        url = build_authorize_url(self.state, gen_code_challenge(self.verifier))
        resp = self.session.get(url, timeout=self.timeout, allow_redirects=True)
        self.did = self.session.cookies.get("oai-did") or str(uuid.uuid4())
        nav = resp.headers.get("x-openai-document-navigation-id")
        if nav:
            self.nav_id = nav
        self.log(f"[1/7] authorize -> {resp.status_code} {resp.url.split('?')[0]} (oai-did={self.did})")
        try:
            eu = self.session.get("https://api.ipify.org", timeout=10)
            if eu.status_code == 200 and eu.text.strip():
                self.egress_ip = eu.text.strip()
                self.log(f"      出口 IP: {self.egress_ip}")
        except Exception:  # noqa: BLE001
            pass
        if resp.status_code >= 400:
            raise AuthError(f"authorize 失败: HTTP {resp.status_code}", status=resp.status_code, step="authorize")
        return url

    def submit_email(self, email: str) -> dict[str, Any]:
        """第 2 步：提交邮箱。"""
        headers = self._api_headers("authorize_continue")
        body = {"username": {"value": email, "kind": "email"}, "screen_hint": "login_or_signup"}
        resp = self.session.post("https://auth.openai.com/api/accounts/authorize/continue",
                                 headers=headers, json=body, timeout=self.timeout)
        data = self._parse(resp, "authorize_continue")
        self._save_session(data)
        self.log(f"[2/7] authorize/continue -> {resp.status_code} page={data.get('page', {}).get('type')}")
        return data

    def submit_password(self, password: str) -> dict[str, Any]:
        """第 3 步：提交密码。返回 page.type = mfa_challenge 或 其他。"""
        headers = self._api_headers("password_verify")
        resp = self.session.post("https://auth.openai.com/api/accounts/password/verify",
                                 headers=headers, json={"password": password}, timeout=self.timeout)
        data = self._parse(resp, "password_verify")
        self._save_session(data)
        payload = (data.get("page") or {}).get("payload") or {}
        factors = payload.get("factors") or []
        # 多因子账号: 同一个号可能挂多个TOTP(换绑/重绑历史遗留), 密钥只对应其一
        # 候选 = 默认因子 + 所有totp型因子, login里逐个尝试直到正确
        def _ftype(f: dict) -> str:
            return str(f.get("type") or f.get("factor_type") or "").lower()
        default_id = payload.get("factor_id") or ""
        cands: list[str] = []
        if default_id:
            cands.append(default_id)
        for f in factors:
            fid = str(f.get("id") or "")
            if fid and fid not in cands and ("totp" in _ftype(f) or "authenticator" in _ftype(f)):
                cands.append(fid)
        if not cands and factors:
            cands = [str(factors[0].get("id") or "")]
        self._mfa_candidates = cands
        self.mfa_factor_id = cands[0] if cands else ""
        if factors:
            self.log(f"      mfa factors={[(_ftype(f) or '?') for f in factors]} 候选{len(cands)}个")
        self.log(f"[3/7] password/verify -> {resp.status_code} page={data.get('page', {}).get('type')}")
        return data

    def issue_mfa_challenge(self) -> dict[str, Any]:
        """第 4 步：申请 MFA 挑战（TOTP）。"""
        if not self.mfa_factor_id:
            raise AuthError("没有可用的 MFA factor", step="issue_challenge")
        headers = self._api_headers(None, accept="*/*")
        body = {"id": self.mfa_factor_id, "type": "totp", "force_fresh_challenge": False}
        resp = self.session.post("https://auth.openai.com/api/accounts/mfa/issue_challenge",
                                 headers=headers, json=body, timeout=self.timeout)
        data = self._parse(resp, "issue_challenge")
        self.log(f"[4/7] mfa/issue_challenge -> {resp.status_code}")
        return data

    def verify_mfa(self, code: str) -> dict[str, Any]:
        """第 5 步：提交 TOTP 验证码。"""
        headers = self._api_headers("verify_mfa")
        body = {"id": self.mfa_factor_id, "type": "totp", "code": code}
        resp = self.session.post("https://auth.openai.com/api/accounts/mfa/verify",
                                 headers=headers, json=body, timeout=self.timeout)
        data = self._parse(resp, "verify_mfa")
        self._save_session(data)
        sess = data.get("oai-client-auth-session") or {}
        self.workspaces = sess.get("workspaces") or []
        self._last_page_type = (data.get("page") or {}).get("type", "") if isinstance(data, dict) else ""
        self.log(f"[5/7] mfa/verify -> {resp.status_code} page={data.get('page', {}).get('type')} "
                 f"workspaces={[(w.get('kind'), w.get('name')) for w in self.workspaces]}")
        return data

    # -- 邮箱验证码（IP 风控触发的二次验证） -------------------------------------
    def send_email_otp(self) -> dict[str, Any]:
        """触发发送邮箱验证码。page=email_otp_send 时调用（send 端点实测为 POST 空体）。"""
        headers = self._api_headers("authorize_continue")
        resp = self.session.post("https://auth.openai.com/api/accounts/email-otp/send",
                                 headers=headers, json={}, timeout=self.timeout)
        if resp.status_code == 405:
            # continue_url 标注 method=GET 的变体
            resp = self.session.get("https://auth.openai.com/api/accounts/email-otp/send",
                                    headers=self._api_headers(None, accept="*/*"), timeout=self.timeout)
        data = self._parse(resp, "email_otp_send")
        self._save_session(data)
        self.log(f"[5.5] email-otp/send -> {resp.status_code} page={data.get('page', {}).get('type')}")
        return data

    def validate_email_otp(self, code: str) -> dict[str, Any]:
        """提交邮箱验证码（抓包：POST email-otp/validate，sentinel flow=email_otp_validate）。"""
        headers = self._api_headers("email_otp_validate")
        resp = self.session.post("https://auth.openai.com/api/accounts/email-otp/validate",
                                 headers=headers, json={"code": code}, timeout=self.timeout)
        data = self._parse(resp, "email_otp_validate")
        self._save_session(data)
        sess = data.get("oai-client-auth-session") or {}
        if sess.get("workspaces"):
            self.workspaces = sess["workspaces"]
        self.log(f"[5.6] email-otp/validate -> {resp.status_code} page={data.get('page', {}).get('type')} "
                 f"workspaces={[(w.get('kind'), w.get('name')) for w in self.workspaces]}")
        return data

    def _handle_email_otp_page(self, data: dict[str, Any],
                               email_code_provider: Optional[Callable[[], str]]) -> dict[str, Any]:
        """检查当前 page 是否需要邮箱验证码，需要则发码->取码->验证，返回最新响应。"""
        page = (data.get("page") or {}).get("type", "")
        if page == "email_otp_send" or ("email-otp/send" in (self.continue_url or "") and not self._code_from_url(self.continue_url)):
            data = self.send_email_otp()
            page = (data.get("page") or {}).get("type", "")
        if (page in ("email_otp_verification", "email_otp_verify")
                or "email-otp/validate" in (self.continue_url or "")
                or ("otp" in page and page != "email_otp_send")):
            if not email_code_provider:
                raise AuthError("该账号要求邮箱验证码（email OTP）验证，但未配置接码方式", step="email_otp")
            self.log("      需要邮箱验证码，等待接码 API 取码...")
            code = (email_code_provider() or "").strip()
            if not code:
                raise AuthError("接码 API 未取到验证码", step="email_otp")
            self.log(f"      取到验证码 {code}，提交验证")
            data = self.validate_email_otp(code)
        return data

    def select_workspace(self, workspace_id: Optional[str] = None, prefer_kind: str = "") -> str:
        """第 6 步：选择 workspace，返回带 code 的回调地址。"""
        if workspace_id is None:
            if not self.workspaces:
                # 纯个人号没有 workspace 可选：前面步骤若已返回带 code 的 continue_url，直接用它进入第 7 步
                code = self._code_from_url(self.continue_url)
                if code:
                    self.code = code
                    self.log("[6/7] 无可选 workspace（个人账号），直接使用已返回的 continue_url code")
                    return self.continue_url
                if "email-otp" in self.continue_url:
                    raise AuthError("该账号要求邮箱验证码（email OTP）二次验证，通常为 IP 风控触发；"
                                    "请换干净的代理 IP 后重试", step="email_otp")
                last_page = getattr(self, "_last_page_type", "") or "?"
                if "add-phone" in (self.continue_url or "") or "add_phone" in last_page:
                    raise AuthError("该账号被 OpenAI 要求绑定手机号验证 (add-phone)，协议登录无法自动完成"
                                    " —— 需在浏览器人工绑一次手机后再用", step="add_phone")
                raise AuthError(f"没有可选 workspace (page={last_page} continue={self.continue_url[:120] or '空'})",
                                step="workspace_select")
            chosen = None
            if prefer_kind:
                chosen = next((w for w in self.workspaces if w.get("kind") == prefer_kind), None)
            if chosen is None:
                # 默认优先选 team（organization），其次 personal，最后第一个
                chosen = next((w for w in self.workspaces if w.get("kind") == "organization"), None)
            if chosen is None:
                chosen = next((w for w in self.workspaces if w.get("kind") == "personal"), None)
            chosen = chosen or self.workspaces[0]
            workspace_id = chosen["id"]
        headers = self._api_headers(None)
        resp = self.session.post("https://auth.openai.com/api/accounts/workspace/select",
                                 headers=headers, json={"workspace_id": workspace_id}, timeout=self.timeout)
        data = self._parse(resp, "workspace_select")
        self._save_session(data)
        cont = data.get("continue_url", "")
        q = parse_qs(urlparse(cont).query)
        code = (q.get("code") or [""])[0]
        if not code:
            raise AuthError(f"workspace/select 未返回 code: {cont[:200]}", step="workspace_select")
        self.code = code
        self.log(f"[6/7] workspace/select -> {resp.status_code} code={code[:20]}...")
        return cont

    def exchange_code(self, code: Optional[str] = None, redirect_uri: str = REDIRECT_URI) -> AuthResult:
        """第 7 步：code + PKCE verifier 兑换 token。"""
        code = code or self.code
        if not code:
            raise AuthError("没有可兑换的 code", step="token")
        form = {
            "grant_type": "authorization_code",
            "client_id": CLIENT_ID,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": self.verifier,
        }
        resp = self.session.post(TOKEN_URL, data=form, headers={"accept": "application/json"}, timeout=self.timeout)
        data = self._parse(resp, "token")
        self.log(f"[7/7] oauth/token -> {resp.status_code}")
        return self._build_result(data)

    def _build_result(self, data: dict[str, Any]) -> AuthResult:
        access = data.get("access_token", "")
        refresh = data.get("refresh_token", "")
        idt = data.get("id_token", "")
        user = extract_user_info(idt, access)
        self.log(f"      登录成功: {user.get('email')} plan={user.get('plan_type')} "
                 f"account={user.get('chatgpt_account_id')} refresh={'yes' if refresh else 'no'}")
        return AuthResult(
            access_token=access, refresh_token=refresh, id_token=idt,
            expires_in=int(data.get("expires_in", 0) or 0),
            token_type=data.get("token_type", "Bearer"), scope=data.get("scope", ""),
            user=user, raw=data,
        )

    def _save_session(self, data: dict[str, Any]) -> None:
        if isinstance(data.get("oai-client-auth-session"), dict):
            self.auth_session = data["oai-client-auth-session"]
        if data.get("continue_url"):
            self.continue_url = data["continue_url"]

    @staticmethod
    def _code_from_url(url: str) -> str:
        if not url:
            return ""
        return (parse_qs(urlparse(url).query).get("code") or [""])[0]

    # -- 一键登录 -------------------------------------------------------------
    def login(self, email: str, password: str, totp_code_provider: Callable[[], str],
              workspace_id: Optional[str] = None, prefer_kind: str = "",
              email_code_provider: Optional[Callable[[], str]] = None) -> AuthResult:
        self.start()
        self.submit_email(email)
        data = self.submit_password(password)
        data = self._handle_email_otp_page(data, email_code_provider)
        if self.mfa_factor_id:
            # 多TOTP因子账号: 逐个候选尝试, Incorrect code 换下一个
            cands = self._mfa_candidates or [self.mfa_factor_id]
            last_err: Optional[Exception] = None
            for i, fid in enumerate(cands):
                self.mfa_factor_id = fid
                try:
                    self.issue_mfa_challenge()
                    data = self.verify_mfa(totp_code_provider())
                    last_err = None
                    break
                except AuthError as exc:
                    last_err = exc
                    if "Incorrect code" in str(exc) and i + 1 < len(cands):
                        self.log(f"      factor {fid[:8]}.. 码不对, 试下一个候选因子")
                        continue
                    raise
            if last_err is not None:
                raise last_err
            data = self._handle_email_otp_page(data, email_code_provider)
        self.select_workspace(workspace_id, prefer_kind)
        return self.exchange_code()


# --------------------------------------------------------------------------
# 刷新 / 校验
# --------------------------------------------------------------------------
def refresh_tokens(refresh_token: str, proxy: Optional[str] = None, timeout: float = 30.0) -> dict[str, Any]:
    sess = _new_session()
    if proxy:
        sess.proxies = {"http": proxy, "https": proxy}
    form = {
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": CLIENT_ID,
        "scope": REFRESH_SCOPES,
    }
    resp = sess.post(TOKEN_URL, data=form, headers={"user-agent": UA, "accept": "application/json"}, timeout=timeout)
    if resp.status_code >= 400:
        raise AuthError(f"刷新失败 HTTP {resp.status_code}: {resp.text[:300]}", status=resp.status_code, step="refresh")
    return resp.json()
