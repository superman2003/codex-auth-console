"""Team 控制台后端：ChatGPT 团队成员 / 邀请 API + 结算席位定时轮换。

纯协议接口（全部实测可用，使用 workspace owner 的 OAuth access_token）：
  GET    /backend-api/accounts/{ws}/users?limit=100&offset=0[&query=]
  GET    /backend-api/accounts/{ws}/invites?include_pending=true&include_requests=false
  POST   /backend-api/accounts/{ws}/invites                     邀请（email_addresses）
  DELETE /backend-api/accounts/{ws}/invites  {email_address}    取消邀请
  DELETE /backend-api/accounts/{ws}/users/{user_id}             踢出成员
  GET    /backend-api/accounts/{ws}/users/seat_type_counts      席位统计
  GET    /backend-api/subscriptions?account_id={ws}             订阅/席位容量

定时逻辑（TeamScheduler，每 15 秒一个 tick）：
  * queued 且到 schedule_invite_at 的席位 → 邀请
  * invited/active 且到 kick_at 的席位      → 踢出（未接受则取消邀请）
  * 踢出后 auto_refill 且轮换席位未满       → 从队列里自动邀请下一个
  * 新成员接受邀请后（ttl_from_accept）     → 重新计算 kick_at = 接受时间 + TTL
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from typing import Any, Optional

import requests

import db
from proxy_chain import ProxyLease, resolve_account_spec

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0")
BASE = "https://chatgpt.com/backend-api"


class TeamError(Exception):
    def __init__(self, message: str, status: int = 0, code: str = ""):
        super().__init__(message)
        self.status = status
        self.code = code

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "code": self.code, "message": str(self)}


class TeamAPI:
    def __init__(self, token: str, workspace_id: str, proxy: Optional[str] = None, timeout: float = 30.0):
        self.workspace_id = workspace_id
        self.timeout = timeout
        self._refresh_cb: Optional[Any] = None  # 撞401/403时回调换新token（每实例仅一次）
        self.session = requests.Session()
        self.session.trust_env = False
        if proxy:
            self.session.proxies = {"http": proxy, "https": proxy}
        self.session.headers.update({
            "authorization": "Bearer " + token,
            "chatgpt-account-id": workspace_id,
            "accept": "application/json",
            "origin": "https://chatgpt.com",
            "referer": "https://chatgpt.com/",
            "user-agent": UA,
            "oai-language": "zh-CN",
        })

    def _req(self, method: str, path: str, *, json_body: Any = None, params: Optional[dict[str, Any]] = None) -> Any:
        url = BASE + path
        resp = None
        last_exc: Optional[Exception] = None
        # 住宅代理出口偶发抖动（SSL EOF / 连接重置）—— 网络层错误重试 3 次，
        # 每次丢弃旧连接池（死隧道）重新 CONNECT，退避 1s/2s。HTTP 层错误不重试。
        for attempt in range(3):
            try:
                resp = self.session.request(method, url, json=json_body, params=params, timeout=self.timeout)
                break
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < 2:
                    try:
                        self.session.close()  # 丢弃死连接，下次重新建隧道
                    except Exception:  # noqa: BLE001
                        pass
                    time.sleep(1.0 + attempt)
        if resp is None:
            raise TeamError(f"网络请求失败（已重试 3 次）: {last_exc}") from last_exc
        # token 被服务端吊销/过期（名义10天寿命可提前 invalidated）——
        # 有 cookie 时自动换新 token 重试一次，每实例只刷一次防空转
        if resp.status_code in (401, 403) and self._refresh_cb:
            cb = self._refresh_cb
            self._refresh_cb = None
            try:
                new_tok = cb() or ""
            except Exception:  # noqa: BLE001
                new_tok = ""
            if new_tok:
                self.session.headers["authorization"] = "Bearer " + new_tok
                try:
                    resp2 = self.session.request(method, url, json=json_body, params=params, timeout=self.timeout)
                    if resp2.status_code < 400:
                        try:
                            return resp2.json() if resp2.text else {}
                        except ValueError:
                            return {"raw": resp2.text[:1000]}
                    resp = resp2  # 重试仍失败 → 带着新响应走原错误解析
                except requests.RequestException:
                    pass
        if resp.status_code >= 400:
            detail = resp.text[:500]
            code = ""
            try:
                d = resp.json()
                if isinstance(d, dict):
                    inner = d.get("detail")
                    if isinstance(inner, dict):
                        code = str(inner.get("code") or "")
                        detail = str(inner.get("message") or inner)
                    elif inner:
                        detail = str(inner)
                    elif d.get("error"):
                        e = d["error"]
                        if isinstance(e, dict):
                            code = str(e.get("code") or "")
                            detail = str(e.get("message") or e)
            except Exception:  # noqa: BLE001
                pass
            raise TeamError(detail, status=resp.status_code, code=code)
        if not resp.text:
            return {}
        try:
            return resp.json()
        except ValueError:
            return {"raw": resp.text[:1000]}

    # ------------------------------ members ------------------------------
    def list_users(self, limit: int = 100, offset: int = 0, query: str = "") -> dict[str, Any]:
        params = {"limit": limit, "offset": offset}
        if query:
            params["query"] = query
        return self._req("GET", f"/accounts/{self.workspace_id}/users", params=params)

    def all_users(self, page: int = 100, max_pages: int = 20) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        offset = 0
        for _ in range(max_pages):
            data = self.list_users(limit=page, offset=offset)
            items = data.get("items") or []
            out.extend(items)
            total = data.get("total")
            offset += page
            if not items or len(items) < page or (isinstance(total, int) and offset >= total):
                break
        return out

    def find_user(self, email: str) -> Optional[dict[str, Any]]:
        target = email.strip().lower()
        data = self.list_users(limit=100, offset=0, query=email.strip())
        for it in data.get("items") or []:
            if (it.get("email") or "").lower() == target:
                return it
        for it in self.all_users():
            if (it.get("email") or "").lower() == target:
                return it
        return None

    def remove_user(self, user_id: str) -> dict[str, Any]:
        return self._req("DELETE", f"/accounts/{self.workspace_id}/users/{user_id}")

    # ------------------------------ invites ------------------------------
    def list_invites(self, include_pending: bool = True, include_requests: bool = False) -> dict[str, Any]:
        params = {
            "include_pending": "true" if include_pending else "false",
            "include_requests": "true" if include_requests else "false",
            "limit": 100,
            "offset": 0,
        }
        return self._req("GET", f"/accounts/{self.workspace_id}/invites", params=params)

    def find_invite(self, email: str) -> Optional[dict[str, Any]]:
        target = email.strip().lower()
        data = self.list_invites()
        for it in data.get("items") or []:
            if (it.get("email_address") or "").lower() == target:
                return it
        return None

    def invite(self, emails: list[str], role: str = "standard-user", seat_type: str = "prolite",
               resend_emails: bool = True) -> dict[str, Any]:
        body = {
            "email_addresses": [e.strip() for e in emails if e.strip()],
            "role": role,
            "seat_type": seat_type,
            "resend_emails": bool(resend_emails),
            "submission_id": str(uuid.uuid4()),
            "submission_surface": "admin_console_members",
            "purchase_authorization_choice": "not_shown",
            "entry_surface": "admin_console_members",
        }
        return self._req("POST", f"/accounts/{self.workspace_id}/invites", json_body=body)

    def cancel_invite(self, email: str) -> dict[str, Any]:
        return self._req("DELETE", f"/accounts/{self.workspace_id}/invites",
                         json_body={"email_address": email.strip()})

    # ------------------------------ info ---------------------------------
    def seat_counts(self) -> dict[str, Any]:
        return self._req("GET", f"/accounts/{self.workspace_id}/users/seat_type_counts")

    def subscription(self) -> dict[str, Any]:
        return self._req("GET", "/subscriptions", params={"account_id": self.workspace_id})

    def preview_seat_update(self, quantities: list[dict[str, Any]]) -> dict[str, Any]:
        """POST /subscriptions/update/preview，只预览不提交。quantities 为目标总数（按 seat_type）。"""
        body = {"account_id": self.workspace_id, "updated_seat_quantities": quantities}
        return self._req("POST", "/subscriptions/update/preview", json_body=body)

    def me(self) -> dict[str, Any]:
        return self._req("GET", "/me")

    def snapshot(self) -> dict[str, Any]:
        """拉取成员、邀请、席位与订阅状态。"""
        try:
            me = self.me()
        except TeamError:
            me = {}
        users = self.all_users()
        invites = (self.list_invites().get("items") or [])
        try:
            seats = self.seat_counts()
        except TeamError as exc:
            seats = {"error": str(exc)}
        try:
            sub = self.subscription()
        except TeamError as exc:
            sub = {"error": str(exc)}
        return {"users": users, "invites": invites, "seats": seats, "subscription": sub, "me": me}


# --------------------------------------------------------------------------
# 母号导入：cookie / access_token
# --------------------------------------------------------------------------
def normalize_cookie(text: str) -> str:
    """支持直接粘贴 Cookie 字符串、JSON 数组（DevTools/EditThisCookie）、{name:value} 对象。"""
    raw = (text or "").strip()
    if not raw:
        return ""
    if raw.startswith("[") or raw.startswith("{"):
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if isinstance(data, list):
            parts = []
            for it in data:
                if isinstance(it, dict) and it.get("name"):
                    parts.append(f"{it['name']}={it.get('value', '')}")
            return "; ".join(parts)
        if isinstance(data, dict):
            if "cookie" in data and isinstance(data["cookie"], str):
                return normalize_cookie(data["cookie"])
            return "; ".join(f"{k}={v}" for k, v in data.items())
    # 只粘贴了 session token 的值（JWE，5 段）→ 自动补 cookie 名
    if "=" not in raw and raw.startswith("eyJ") and len(raw.split(".")) >= 5:
        return "__Secure-next-auth.session-token=" + raw
    # 去掉可能的 "Cookie:" 前缀和换行
    lines = [ln.strip() for ln in raw.replace("\r", "").split("\n") if ln.strip()]
    if raw.lower().startswith("cookie:"):
        raw = raw[7:].strip()
    # "name=value; name2=value2" → 标准化
    parts = [p.strip() for p in raw.split(";") if "=" in p]
    return "; ".join(parts)


def fetch_chatgpt_session(cookie_header: str, proxy: Optional[str] = None) -> dict[str, Any]:
    sess = requests.Session()
    sess.trust_env = False
    if proxy:
        sess.proxies = {"http": proxy, "https": proxy}
    headers = {
        "cookie": cookie_header,
        "user-agent": UA,
        "accept": "application/json",
        "referer": "https://chatgpt.com/",
        "x-openai-target-path": "/api/auth/session",
        "x-openai-target-route": "/api/auth/session",
    }
    try:
        r = sess.get("https://chatgpt.com/api/auth/session", headers=headers, timeout=30)
    except requests.RequestException as exc:
        raise TeamError(f"读取 chatgpt.com 会话失败: {exc}") from exc
    if r.status_code != 200:
        raise TeamError(f"会话无效（HTTP {r.status_code}）: {r.text[:200]}", status=r.status_code)
    try:
        data = r.json()
    except ValueError as exc:
        raise TeamError("会话响应不是 JSON") from exc
    if not data.get("accessToken"):
        raise TeamError("cookie 无效或已过期（会话里没有 accessToken）")
    return data


def _decode_jwt(token: str) -> dict[str, Any]:
    try:
        import base64 as _b64
        p = token.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(_b64.urlsafe_b64decode(p))
    except Exception:  # noqa: BLE001
        return {}


def extract_tokens_mixed(text: str) -> list[str]:
    """从混合输入提取所有 access token（去重保序）。

    策略：花括号平衡扫描抠出 JSON 对象（单行/美化/连贴皆可）按 key 提取，
    已消费字符剔除后再做 JWT 正则兜底 —— 避免误收同 session 里的 id_token。
    """
    t = (text or "").strip()
    if not t:
        return []
    out: list[str] = []

    def _add(tok: str) -> None:
        if tok and tok not in out:
            out.append(tok)

    def _from_obj(obj) -> bool:
        if not isinstance(obj, dict):
            return False
        for key in ("accessToken", "access_token"):
            v = obj.get(key)
            if isinstance(v, str) and v.startswith("eyJ"):
                _add(v)
                return True
        creds = obj.get("credentials")
        if isinstance(creds, dict):
            v = creds.get("access_token")
            if isinstance(v, str) and v.startswith("eyJ"):
                _add(v)
                return True
        return False

    consumed = bytearray(len(t))  # 1 = 已消费
    depth = 0
    start = -1
    in_str = False
    esc = False
    for i, ch in enumerate(t):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            if depth > 0:
                depth -= 1
                if depth == 0 and start >= 0:
                    blob = t[start:i + 1]
                    try:
                        if _from_obj(json.loads(blob)):
                            for j in range(start, i + 1):
                                consumed[j] = 1
                    except Exception:  # noqa: BLE001
                        pass
                    start = -1

    # 剩余文本 = 未消费字符（按位保留换行，便于正则跨段不粘连）
    rest = "".join(chr(10) if consumed[i] else ch for i, ch in enumerate(t))
    for jwt in _JWT_RE.findall(rest):
        _add(jwt)
    # 全文无 JSON 时，优先挑带 workspace 特征的排前面（本来就是追加顺序，无需重排）
    return out


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")


def extract_access_token(text: str) -> str:
    """从任意粘贴内容提取 access token。

    兼容：纯 JWT / chatgpt session JSON（accessToken）/ codex session（access_token）/
    sub2api 导出（credentials.access_token）/ 混在杂文本里的 JWT。
    """
    t = (text or "").strip()
    if not t:
        return ""
    if t.startswith("eyJ") and chr(10) not in t and "{" not in t:
        return t
    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            for key in ("accessToken", "access_token"):
                v = obj.get(key)
                if isinstance(v, str) and v.startswith("eyJ"):
                    return v
            creds = obj.get("credentials")
            if isinstance(creds, dict):
                v = creds.get("access_token")
                if isinstance(v, str) and v.startswith("eyJ"):
                    return v
    except Exception:  # noqa: BLE001
        pass
    # 正则兜底：优先挑 payload 里带 chatgpt_account_id 的（真 access token 特征）
    candidates = _JWT_RE.findall(t)
    for jwt in candidates:
        try:
            if "chatgpt_account_id" in json.dumps(_decode_jwt(jwt)):
                return jwt
        except Exception:  # noqa: BLE001
            pass
    return candidates[0] if candidates else ""


def token_info(token: str) -> dict[str, Any]:
    try:
        c = _decode_jwt(token)
    except Exception:  # noqa: BLE001
        c = {}
    auth = c.get("https://api.openai.com/auth") or {}
    prof = c.get("https://api.openai.com/profile") or {}
    return {
        "email": prof.get("email") or c.get("email") or "",
        "name": prof.get("name") or c.get("name") or "",
        "chatgpt_account_id": auth.get("chatgpt_account_id") or c.get("chatgpt_account_id") or "",
        "user_id": auth.get("user_id") or auth.get("chatgpt_user_id") or "",
        "plan_type": auth.get("chatgpt_plan_type") or c.get("chatgpt_plan_type") or "",
        "exp": int(c.get("exp") or 0),
    }


def import_master_session(cookie: str = "", access_token: str = "", workspace_id: str = "",
                          name: str = "", proxy: Optional[str] = None) -> dict[str, Any]:
    """把母号 cookie / access_token 导入成 team 配置字段。"""
    token = extract_access_token(access_token) if access_token else ""
    cookie_header = normalize_cookie(cookie)
    # 整页粘贴 session JSON 时：顺手提取 sessionToken 存为 cookie（续命能力的关键）
    if not cookie_header and access_token:
        m = re.search(r'"sessionToken"\s*:\s*"(eyJ[^"]+)"', access_token)
        if m:
            cookie_header = "__Secure-next-auth.session-token=" + m.group(1)
    if not token and not cookie_header and access_token:
        # 误投/混杂输入兜底：提取不出 token 就按 cookie 再试一次
        cookie_header = normalize_cookie(access_token)
    if not token and cookie_header:
        data = fetch_chatgpt_session(cookie_header, proxy=proxy)
        token = data.get("accessToken") or ""
        acc = data.get("account") or {}
        user = data.get("user") or {}
        info = token_info(token)
        return {
            "name": name or user.get("email") or info.get("email") or "母号",
            "token_override": token,
            "token_exp": int(info.get("exp") or 0),
            "cookie": cookie_header,
            "workspace_id": (workspace_id or acc.get("id") or info.get("chatgpt_account_id") or ""),
            "email": user.get("email") or info.get("email") or "",
            "plan_type": acc.get("planType") or info.get("plan_type") or "",
        }
    if not token:
        raise TeamError("请填写 cookie 或 access_token")
    info = token_info(token)
    if not info.get("chatgpt_account_id") and not workspace_id:
        raise TeamError("无法从 token 里解析 workspace_id，请手动填写")
    return {
        "name": name or info.get("email") or "母号",
        "token_override": token,
        "token_exp": int(info.get("exp") or 0),
        "cookie": cookie_header,
        "workspace_id": workspace_id or info.get("chatgpt_account_id") or "",
        "email": info.get("email") or "",
        "plan_type": info.get("plan_type") or "",
    }


# --------------------------------------------------------------------------
# token / 代理解析
# --------------------------------------------------------------------------
def _refresh_account_token(acc: dict[str, Any]) -> dict[str, Any]:
    from codex_client import refresh_tokens

    spec, _ = resolve_account_spec(acc.get("proxy") or "", acc.get("email") or "owner", db.default_proxy())
    with ProxyLease(spec, rotate_sid=False, strict=True) as proxy_url:
        data = refresh_tokens(acc["refresh_token"], proxy=proxy_url)
    access = data.get("access_token", "")
    refresh = data.get("refresh_token") or acc.get("refresh_token", "")
    idt = data.get("id_token") or acc.get("id_token", "")
    exp = int(time.time()) + int(data.get("expires_in", 0) or 0)
    db.update_account(acc["id"], access_token=access, refresh_token=refresh, id_token=idt, expires_at=exp)
    acc = dict(acc)
    acc.update({"access_token": access, "refresh_token": refresh, "id_token": idt, "expires_at": exp})
    return acc


def build_api(config: dict[str, Any]) -> TeamAPI:
    """根据配置构造 TeamAPI：token_override / 母号 cookie / 授权账号（过期自动刷新）。

    代理策略（fail-closed）：配置 proxy 字段 → 全局默认代理（按配置派生固定 sid）→ 都没有则报错拒绝。
    lease 包住整个构造过程（包括 cookie 换 token），调用方用完必须 close_api()。
    """
    workspace = (config.get("workspace_id") or "").strip()
    token = (config.get("token_override") or "").strip()
    token_exp = int(config.get("token_exp") or 0)
    cookie = (config.get("cookie") or "").strip()

    spec, _ = resolve_account_spec(
        (config.get("proxy") or "").strip(),
        f"teamcfg-{config.get('id')}",
        db.default_proxy(),
    )
    lease = ProxyLease(spec, rotate_sid=False, strict=True)
    proxy_url = lease.__enter__()
    try:
        # token 快过期/已过期时先用 cookie 换新 token
        if token and token_exp and token_exp < time.time() + 120 and cookie:
            try:
                data = fetch_chatgpt_session(cookie, proxy=proxy_url)
                new_tok = data.get("accessToken") or ""
                if new_tok:
                    info = token_info(new_tok)
                    token = new_tok
                    token_exp = int(info.get("exp") or 0)
                    workspace = workspace or info.get("chatgpt_account_id") or ""
                    db.team_update_config(int(config["id"]), token_override=token, token_exp=token_exp)
                    config = dict(config, token_override=token, token_exp=token_exp)
            except TeamError:
                pass

        def _refresh_token() -> str:
            """撞401/403时用 cookie 重取新 token 并落库（母号 token 可被服务端提前吊销）。"""
            if not cookie:
                return ""
            try:
                data = fetch_chatgpt_session(cookie, proxy=proxy_url)
            except TeamError:
                return ""
            new_tok = data.get("accessToken") or ""
            if new_tok:
                info = token_info(new_tok)
                try:
                    db.team_update_config(int(config["id"]), token_override=new_tok,
                                          token_exp=int(info.get("exp") or 0))
                except Exception:  # noqa: BLE001
                    pass
            return new_tok

        if token:
            if not workspace:
                raise TeamError("使用手动 access_token 时必须填写 workspace_id")
            api = TeamAPI(token, workspace, proxy=proxy_url)
            api._lease = lease  # type: ignore[attr-defined]
            api._refresh_cb = _refresh_token
            return api

        if cookie:
            data = fetch_chatgpt_session(cookie, proxy=proxy_url)
            token = data.get("accessToken") or ""
            acc0 = data.get("account") or {}
            info = token_info(token)
            workspace = workspace or acc0.get("id") or info.get("chatgpt_account_id") or ""
            if not workspace:
                raise TeamError("无法确定 workspace_id，请手动填写")
            db.team_update_config(int(config["id"]), token_override=token,
                                  token_exp=int(info.get("exp") or 0))
            api = TeamAPI(token, workspace, proxy=proxy_url)
            api._lease = lease  # type: ignore[attr-defined]
            api._refresh_cb = _refresh_token
            return api

        acc = db.get_account(int(config.get("owner_account_id") or 0))
        if not acc:
            raise TeamError("没有设置团队管理账号（owner account）")
        if not acc.get("access_token"):
            raise TeamError("该账号还没有授权，请先在「账号授权」里完成授权")
        workspace = workspace or acc.get("chatgpt_account_id") or ""
        if not workspace:
            raise TeamError("无法确定 workspace_id，请手动填写")
        if int(acc.get("expires_at") or 0) < time.time() + 120 and acc.get("refresh_token"):
            acc = _refresh_account_token(acc)
        api = TeamAPI(acc["access_token"], workspace, proxy=proxy_url)
        api._lease = lease  # type: ignore[attr-defined]
        return api
    except Exception:
        lease.__exit__(None, None, None)
        raise


def close_api(api: TeamAPI) -> None:
    lease = getattr(api, "_lease", None)
    if lease is not None:
        try:
            lease.__exit__(None, None, None)
        except Exception:  # noqa: BLE001
            pass


def _parse_iso_ts(s: str) -> int:
    """把 ISO 时间（UTC，可能带毫秒/Z/偏移）转成 unix 时间戳；失败返回 0。"""
    if not s:
        return 0
    try:
        from datetime import datetime, timezone
        t = s.strip().replace("Z", "+00:00")
        # 去掉超过 6 位的微秒
        import re
        t = re.sub(r"(\.\d+)\d+", lambda m: m.group(1)[:7], t, count=1)
        dt = datetime.fromisoformat(t)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp())
    except Exception:  # noqa: BLE001
        return 0


# --------------------------------------------------------------------------
# 定时调度
# --------------------------------------------------------------------------
class TeamScheduler:
    def __init__(self, interval: float = 15.0):
        self.interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._next_due: dict[int, float] = {}

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="team-scheduler", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # 自适应降频：活跃 15s / 闲置 300s / 出错 600s —— 降低对 OpenAI 的机器化请求指纹
    FAST_INTERVAL = 15.0
    SLOW_INTERVAL = 300.0
    ERROR_INTERVAL = 600.0

    def wake(self, config_id: int) -> None:
        """外部操作（邀请/pipeline启动等）后唤醒：立即恢复快轮询。"""
        self._next_due[config_id] = 0.0

    def _interval_for(self, config_id: int) -> float:
        cfg = db.team_get_config(config_id)
        if not cfg:
            return self.SLOW_INTERVAL
        if (cfg.get("last_error") or "").strip():
            return self.ERROR_INTERVAL
        for s in db.team_list_seats(config_id):
            if (s.get("pipeline_status") or "") == "running":
                return self.FAST_INTERVAL
        return self.SLOW_INTERVAL

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            now = time.time()
            for cfg in db.team_list_configs():
                if not cfg.get("enabled"):
                    continue
                cid = int(cfg["id"])
                if now < self._next_due.get(cid, 0.0):
                    continue
                try:
                    self.tick(cfg)
                except Exception as exc:  # noqa: BLE001
                    db.team_update_config(cid, last_error=str(exc)[:300], last_run_at=db.now())
                self._next_due[cid] = time.time() + self._interval_for(cid)

    def tick(self, cfg: dict[str, Any]) -> None:
        cfg_id = cfg["id"]
        api = build_api(cfg)
        try:
            self._tick_with(cfg, api)
            db.team_update_config(cfg_id, last_error="")
        finally:
            close_api(api)

    def _tick_with(self, cfg: dict[str, Any], api: TeamAPI) -> None:
        cfg_id = cfg["id"]
        now = int(time.time())
        ttl = int(cfg.get("seat_ttl_seconds") or 259200)
        seats = db.team_list_seats(cfg_id)
        try:
            users = api.all_users()
            invites = api.list_invites().get("items") or []
            snap = {"users": users, "invites": invites}
        except TeamError as exc:
            db.team_update_config(cfg_id, last_error=f"{exc}", last_run_at=now)
            return

        users_by_email = {(u.get("email") or "").lower(): u for u in snap["users"]}
        invites_by_email = {(i.get("email_address") or "").lower(): i for i in snap["invites"]}

        # 1) 同步已有席位状态
        for seat in seats:
            email = seat["email"].lower()
            if seat["status"] in ("kicked", "canceled", "failed"):
                continue
            u = users_by_email.get(email)
            inv = invites_by_email.get(email)
            if u:
                fields: dict[str, Any] = {"user_id": u.get("id", ""), "status": "active",
                                          "seat_type": u.get("seat_type") or ""}
                accepted = _parse_iso_ts(u.get("created_time") or "")
                # pipeline 成功的席位：kick_at 由 pipeline 按「拿到 token 时间 + TTL」写入，
                # 调度器不得再用接受时间覆盖（token 到手才是买家可用时长起点）
                token_timed = seat.get("pipeline_status") == "success"
                if not seat["accepted_at"]:
                    fields["accepted_at"] = accepted or now
                    if cfg.get("ttl_from_accept") and ttl > 0 and not token_timed:
                        base = accepted or now
                        # 接受时间早于现在时，保留已消耗的 TTL
                        fields["kick_at"] = base + ttl
                elif cfg.get("ttl_from_accept") and ttl > 0 and not token_timed:
                    base = seat["accepted_at"] or accepted or now
                    want = base + ttl
                    if seat["kick_at"] != want and abs(want - seat["kick_at"]) > 5:
                        fields["kick_at"] = want
                if not seat["invite_at"]:
                    fields["invite_at"] = seat["created_at"] or now
                if fields.get("status") != seat["status"] or "kick_at" in fields or "user_id" in fields:
                    db.team_update_seat(seat["id"], **fields)
            elif inv:
                if seat["status"] != "invited" or seat["invite_id"] != (inv.get("id") or ""):
                    db.team_update_seat(seat["id"], status="invited", invite_id=inv.get("id") or "",
                                        invite_at=seat["invite_at"] or now,
                                        kick_at=seat["kick_at"] or (now + ttl))
            else:
                # 既不在成员列表也不在 pending 邀请列表。
                # 注意：接受邀请后成员资料同步有延迟，email 可能暂时为 null 导致按邮箱匹配不到，
                # 此时邀请已从 pending 消失 —— 不能一律视为邀请失效。
                pst = seat.get("pipeline_status") or ""
                if seat["status"] == "invited" and pst == "success":
                    # pipeline 已成功且邀请消失 = 已被接受为成员（资料未同步），直接转正
                    db.team_update_seat(seat["id"], status="active", note=seat["note"] or "已接受")
                    db.team_log(cfg_id, "sync", email, "邀请已消耗+pipeline成功，视为已接受（成员资料同步延迟）")
                elif seat["status"] == "invited" and pst == "running":
                    pass  # pipeline 进行中，不做任何判定
                elif seat["status"] == "invited":
                    # 宽限期：邀请发出 30 分钟内不判失效（覆盖资料同步延迟窗口）
                    age = now - int(seat.get("invite_at") or seat.get("created_at") or now)
                    if age > 1800:
                        db.team_update_seat(seat["id"], status="canceled", note=seat["note"] or "邀请已失效")
                        db.team_log(cfg_id, "canceled", email, "邀请已失效（不在 pending 列表中）")

        # 重新读取，进入执行阶段。
        # 席位预算只统计「与配置同类型」的席位（如 prolite 车只算高级席位）——
        # master/永久成员占的 standard 席位不消耗高级席位配额，不参与计数。
        cfgtype = cfg.get("seat_type") or "prolite"
        def _counts_budget(s: dict) -> bool:
            if s["status"] not in ("invited", "active"):
                return False
            st = s.get("seat_type") or ""
            return not st or st == cfgtype  # 空值视为匹配（兼容未回填的旧记录）
        seats = db.team_list_seats(cfg_id)
        active_n = sum(1 for s in seats if _counts_budget(s))

        # 2) 到点邀请
        for seat in seats:
            if seat["status"] != "queued":
                continue
            if seat["schedule_invite_at"] and seat["schedule_invite_at"] > now:
                continue
            if cfg.get("seat_limit") and active_n >= int(cfg["seat_limit"]) and seat["source"] == "rotation":
                continue
            if seat["source"] == "rotation" and not cfg.get("auto_refill", 1):
                continue
            if seat["schedule_invite_at"] == 0 and seat["source"] == "rotation" and cfg.get("seat_limit") and active_n >= int(cfg["seat_limit"]):
                continue
            try:
                # 席位类型取自配置（默认 prolite 高级席位，可切 default 用于测试）
                res = api.invite([seat["email"]], role=cfg.get("role") or "standard-user",
                                 seat_type=(cfg.get("seat_type") or "prolite"), resend_emails=True)
            except TeamError as exc:
                msg = str(exc)
                low = msg.lower()
                if "premium" in low or "prolite" in low or "capacity" in low or "seat" in low:
                    msg = msg + "（提示：高级席位容量可能未购买/已用尽，请先在 ChatGPT 后台开通 Premium 席位）"
                if _is_transient_invite_error(msg):
                    db.team_log(cfg_id, "invite_retry", seat["email"], "暂时性错误，下轮自动重试: " + msg[:200])
                    continue
                db.team_update_seat(seat["id"], status="failed", note=msg[:300])
                db.team_log(cfg_id, "invite_failed", seat["email"], msg[:300])
                continue
            already = [e.lower() for e in (res.get("already_member_emails") or [])]
            errored = res.get("errored_emails") or []
            if already:
                db.team_update_seat(seat["id"], status="active", note="已经是成员")
                db.team_log(cfg_id, "invite_skip", seat["email"], "已经是成员")
                continue
            if errored or not (res.get("account_invites") or []):
                errtxt = json.dumps(errored, ensure_ascii=False)
                if _is_transient_invite_error(errtxt):
                    db.team_log(cfg_id, "invite_retry", seat["email"], "暂时性错误，下轮自动重试: " + errtxt[:200])
                    continue
                db.team_update_seat(seat["id"], status="failed", note=json.dumps(errored)[:300])
                db.team_log(cfg_id, "invite_failed", seat["email"], json.dumps(res)[:300])
                continue
            inv = (res.get("account_invites") or [])[0]
            db.team_update_seat(seat["id"], status="invited", invite_id=inv.get("id", ""),
                                invite_at=now, kick_at=now + ttl if ttl > 0 else 0,
                                note="已邀请", seat_type=cfgtype)
            db.team_log(cfg_id, "invite", seat["email"], f"已邀请，{ttl}秒后到期")
            _maybe_trigger_pipeline(cfg, seat["email"])
            active_n += 1

        # 3) 到点踢人
        seats = db.team_list_seats(cfg_id)
        for seat in seats:
            if seat["status"] not in ("invited", "active"):
                continue
            if not seat["kick_at"] or seat["kick_at"] > now:
                continue
            email = seat["email"]
            try:
                u = api.find_user(email)
                if u:
                    api.remove_user(u["id"])
                    action = "kick"
                    msg = "已踢出成员"
                else:
                    inv = api.find_invite(email)
                    if inv:
                        api.cancel_invite(email)
                        action = "cancel_invite"
                        msg = "已取消邀请（未接受）"
                    else:
                        action = "expire"
                        msg = "成员/邀请已不存在"
            except TeamError as exc:
                db.team_log(cfg_id, "kick_failed", email, str(exc)[:300])
                continue
            db.team_update_seat(seat["id"], status="kicked", kicked_at=now, note=msg)
            db.team_log(cfg_id, action, email, msg)
            if purge_pool_zombie(email):
                db.team_log(cfg_id, "pool_purge", email, "下车号号池条目已删除")
            active_n = max(0, active_n - 1)

        # 3.5) pipeline 瞬时故障自动重试（sentinel断流/SSL/超时类）：退避 2m→4m→8m→16m→30m，最多 5 次
        for seat in seats:
            if (seat.get('pipeline_status') or '') != 'failed' or seat['status'] not in ('invited', 'active'):
                continue
            msg = seat.get('pipeline_msg') or ''
            if not _is_transient_pipeline_error(msg):
                continue
            key = (cfg_id, int(seat['id']))
            cnt, nxt = _pl_retry.get(key, (0, 0))
            if cnt >= 5 or now < nxt:
                continue
            try:
                import pipeline as pipeline_mod
                if pipeline_mod.is_running(cfg_id, seat['email']):
                    continue
            except Exception:  # noqa: BLE001
                pass
            _pl_retry[key] = (cnt + 1, now + min(120 * (2 ** cnt), 1800))
            db.team_log(cfg_id, 'pipeline_retry', seat['email'], f'瞬时故障自动重试 第{cnt + 1}次/共5次: {msg[:100]}')
            _maybe_trigger_pipeline(cfg, seat['email'], force=True)

        # 4) 自动补位：槽位未满则邀请队列中的下一个
        if cfg.get("auto_refill", 1) and cfg.get("seat_limit") and int(cfg["seat_limit"]) > 0:
            seats = db.team_list_seats(cfg_id)
            active_n = sum(1 for s in seats if _counts_budget(s))
            for seat in seats:
                if active_n >= int(cfg["seat_limit"]):
                    break
                if seat["status"] != "queued" or seat["source"] != "rotation":
                    continue
                if seat["schedule_invite_at"] and seat["schedule_invite_at"] > now:
                    continue
                try:
                    res = api.invite([seat["email"]], role=cfg.get("role") or "standard-user",
                                     seat_type=(cfg.get("seat_type") or "prolite"), resend_emails=True)
                except TeamError as exc:
                    msg = str(exc)
                    if any(k in msg.lower() for k in ("premium", "prolite", "capacity", "seat")):
                        msg += "（提示：高级席位容量可能未购买/已用尽）"
                    if _is_transient_invite_error(msg):
                        db.team_log(cfg_id, "invite_retry", seat["email"], "暂时性错误，下轮自动重试: " + msg[:200])
                        continue
                    db.team_update_seat(seat["id"], status="failed", note=msg[:300])
                    db.team_log(cfg_id, "invite_failed", seat["email"], msg[:300])
                    continue
                if res.get("already_member_emails"):
                    db.team_update_seat(seat["id"], status="active", note="已经是成员")
                    db.team_log(cfg_id, "invite_skip", seat["email"], "已经是成员")
                    active_n += 1
                    continue
                if res.get("errored_emails") or not (res.get("account_invites") or []):
                    db.team_update_seat(seat["id"], status="failed", note=json.dumps(res)[:300])
                    db.team_log(cfg_id, "invite_failed", seat["email"], json.dumps(res)[:300])
                    continue
                inv = (res.get("account_invites") or [])[0]
                db.team_update_seat(seat["id"], status="invited", invite_id=inv.get("id", ""),
                                    invite_at=now, kick_at=now + ttl if ttl > 0 else 0, note="自动补位邀请",
                                    seat_type=cfgtype)
                db.team_log(cfg_id, "refill", seat["email"], f"自动补位，{ttl}秒后到期")
                _maybe_trigger_pipeline(cfg, seat["email"])
                active_n += 1

        db.team_update_config(cfg_id, last_run_at=now, last_error="")


ZERO_DECIMAL_CURRENCIES = {
    "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA",
    "PYG", "RWF", "VND", "VUV", "XAF", "XOF", "XPF",
}
THREE_DECIMAL_CURRENCIES = {"BHD", "IQD", "JOD", "KWD", "LYD", "OMR", "TND"}
FOUR_DECIMAL_CURRENCIES = {"CLF", "UYW"}


def currency_minor_unit(currency: str) -> int:
    c = (currency or "").upper()
    if c in ZERO_DECIMAL_CURRENCIES:
        return 0
    if c in THREE_DECIMAL_CURRENCIES:
        return 3
    if c in FOUR_DECIMAL_CURRENCIES:
        return 4
    return 2




def _email_in_any_team(email: str) -> bool:
    """该邮箱是否在任何配置的团里仍有席位（kicked/canceled/failed 视为已下车）。"""
    email = (email or "").strip().lower()
    try:
        for cfg in db.team_list_configs():
            for s in db.team_list_seats(int(cfg["id"])):
                if (s.get("email") or "").strip().lower() == email                         and (s.get("status") or "") not in ("kicked", "canceled", "failed"):
                    return True
    except Exception:  # noqa: BLE001
        pass
    return False


def purge_pool_zombie(email: str) -> bool:
    """下车号的号池僵尸清理：不在任何团才删池内条目, best-effort 静默。
    不删的话重授权会以个人空间 free token 复活它, 污染号池。"""
    try:
        if _email_in_any_team(email):
            return False
        import sub2api
        return bool(sub2api.delete_account(email))
    except Exception:  # noqa: BLE001
        return False


def kick_all_premium(cfg: dict[str, Any]) -> dict[str, Any]:
    """一键踢出 workspace 内全部高级席位(prolite)普通成员。owner/standard 席位不动。
    返回 {kicked: [...], failed: [{id,error}], skipped_owner: n}。"""
    api = build_api(cfg)
    kicked, failed = [], []
    try:
        users = api.all_users()
    finally:
        close_api(api)
    targets = [u for u in users
               if u.get("seat_type") == "prolite" and "owner" not in str(u.get("role") or "").lower()]
    api = build_api(cfg)
    try:
        for u in targets:
            label = u.get("email") or u.get("name") or u.get("id")
            try:
                api.remove_user(u["id"])
                kicked.append(label)
                db.team_log(int(cfg["id"]), "kick", str(label), "批量踢高级席位")
            except TeamError as exc:
                # 串行锁等暂时性错误：等4秒重试一次
                if _is_transient_invite_error(str(exc)):
                    time.sleep(4)
                    try:
                        api.remove_user(u["id"])
                        kicked.append(label)
                        db.team_log(int(cfg["id"]), "kick", str(label), "批量踢高级席位(重试成功)")
                        continue
                    except TeamError as exc2:
                        failed.append({"id": label, "error": str(exc2)[:200]})
                else:
                    failed.append({"id": label, "error": str(exc)[:200]})
            time.sleep(1)  # 温和串行，避免触发订阅锁
    finally:
        close_api(api)
    # 本地台账同步：该配置所有 invited/active 席位标记 kicked
    now = int(time.time())
    purged = 0
    for s in db.team_list_seats(int(cfg["id"])):
        if s["status"] in ("invited", "active"):
            db.team_update_seat(s["id"], status="kicked", kicked_at=now, note="批量踢高级席位")
            if purge_pool_zombie(s["email"]):
                purged += 1
    return {"kicked": kicked, "failed": failed, "total_targets": len(targets), "pool_purged": purged}


def _is_transient_invite_error(msg: str) -> bool:
    """OpenAI侧暂时性错误（订阅串行锁/限流/5xx）——不应判死，留给下轮调度重试。"""
    low = (msg or "").lower()
    keys = ["另一项订阅更新", "being processed", "try again", "rate limit", "too many",
            "500", "502", "503", "504", "timeout", "temporarily"]
    return any(k in low for k in keys)

_pl_retry: dict = {}  # (cfg_id, seat_id) -> (已试次数, 下次重试ts) —— pipeline 瞬时故障退避

_PL_TRANSIENT_KEYS = ('sentinel', 'ssl', 'eof', 'timeout', 'timed out', 'connection', 'aborted',
                      'reset', '10053', '10054', '10060', '502', '503', '504', 'max retries', 'proxy',
                      'tunnel', 'network', 'unreachable', 'broken pipe', 'refused', 'temporarily',
                      'remote end closed', 'bad gateway')


def _is_transient_pipeline_error(msg: str) -> bool:
    low = (msg or '').lower()
    return any(k in low for k in _PL_TRANSIENT_KEYS)


def _renewal_count(capacity: list[dict[str, Any]], seat_type: str) -> int:
    """该席位类型在续费时的目标数量（renewal_requested ?? paid），与官方 UI 一致。"""
    for item in capacity or []:
        if item.get("type") == seat_type:
            val = item.get("renewal_requested")
            if val is None:
                val = item.get("paid")
            try:
                return max(0, int(val or 0))
            except (TypeError, ValueError):
                return 0
    return 0


def premium_seat_cost(api: TeamAPI) -> dict[str, Any]:
    """查询「新增 1 个高级席位（prolite）」的费用预览。只读，不提交任何变更。

    协议证据（admin console chunk 831255/294630）：
      POST /subscriptions/update/preview
      body: {account_id, updated_seat_quantities: [{seat_type, quantity} ...]}
      quantity 为该类型续费时的目标总数；请求需同时带上 default（保持现状）和 prolite（+1），
      否则 422 "The seat change does not match this workspace plan"。
    """
    sub = api.subscription()
    capacity = sub.get("seat_capacity") or []
    cur_standard = _renewal_count(capacity, "default")
    cur_premium = _renewal_count(capacity, "prolite")
    quantities = [
        {"seat_type": "default", "quantity": cur_standard},
        {"seat_type": "prolite", "quantity": cur_premium + 1},
    ]
    preview = api.preview_seat_update(quantities)

    currency = str(preview.get("currency") or "usd").upper()
    minor = currency_minor_unit(currency)
    divisor = 10 ** minor

    def money(raw: Any) -> Optional[float]:
        try:
            return round(int(raw) / divisor, minor)
        except (TypeError, ValueError):
            return None

    amount_due = preview.get("amount_due") or {}
    proposed = preview.get("proposed_recurring") or {}
    line_items = proposed.get("line_items") or []
    premium_item = next((it for it in line_items if it.get("seat_type") == "prolite"), {})
    standard_item = next((it for it in line_items if it.get("seat_type") == "default"), {})

    return {
        "currency": currency,
        "minor_unit": minor,
        # 立即应付（按当前计费周期剩余时间比例折算）
        "amount_due": money(amount_due.get("amount")),
        "amount_due_excluding_tax": money(amount_due.get("amount_excluding_tax")),
        "tax_amount": money(amount_due.get("tax_amount")),
        # 高级席位单价（每席每计费周期，续费价）
        "premium_unit_amount": money(premium_item.get("unit_amount")),
        "price_interval": proposed.get("price_interval") or (preview.get("current_recurring") or {}).get("price_interval") or "",
        "renewal_date": sub.get("renews_at") or (sub.get("entitlement") or {}).get("renews_at") or "",
        "active_until": sub.get("active_until") or "",
        "change_effective_at": preview.get("change_effective_at") or "",
        # 现状与目标
        "current_premium_seats": cur_premium,
        "target_premium_seats": cur_premium + 1,
        "current_standard_seats": cur_standard,
        "has_payment_method": bool(preview.get("default_payment_method")),
        # 调试用原始量（minor units）
        "raw": {
            "amount_due_minor": amount_due.get("amount"),
            "premium_unit_minor": premium_item.get("unit_amount"),
            "standard_unit_minor": standard_item.get("unit_amount"),
        },
    }



def _maybe_trigger_pipeline(cfg: dict[str, Any], email: str, force: bool = False) -> None:
    """邀请成功后若开启 auto_pipeline（或本次显式指定），后台自动执行 登录→接受→团队空间重登。"""
    if not force and not cfg.get("auto_pipeline", 0):
        return
    try:
        import pipeline
        if pipeline.trigger(cfg, email):
            db.team_log(int(cfg["id"]), "pipeline", email, "已加入自动授权 pipeline 队列")
            try:
                scheduler.wake(int(cfg["id"]))
            except Exception:  # noqa: BLE001
                pass
    except Exception as exc:  # noqa: BLE001
        db.team_log(int(cfg["id"]), "pipeline_failed", email, f"触发失败: {exc}"[:200])


scheduler = TeamScheduler()


# --------------------------------------------------------------------------
# 对外操作（Web API 调用）
# --------------------------------------------------------------------------

def parse_cred_line(line: str) -> Optional[dict[str, str]]:
    """解析单行账号凭证，返回 {email,password,totp,mail_url} 或 None。支持:
      - email----password----2FA            (---- 格式, 密码可含 ----)
      - email----password----2FA----mailurl (---- 格式带接码地址)
      - email<TAB/空格>password<TAB>2FA<TAB>mailurl  (四段空白分隔, 1381288 类)
      - email<TAB/空格>password<TAB>2FA              (三段空白分隔)
    """
    line = (line or "").strip()
    if not line or "@" not in line.split()[0].split("----")[0]:
        return None
    out = {"email": "", "password": "", "totp": "", "mail_url": ""}
    if "----" in line:
        parts = [p.strip() for p in line.split("----")]
        out["email"] = parts[0].lower()
        rest = parts[1:]
        if rest and rest[-1].lower().startswith(("http://", "https://")):
            out["mail_url"] = rest.pop(-1)
        if len(rest) >= 2:
            out["totp"] = rest[-1].replace(" ", "")
            out["password"] = "----".join(rest[:-1]).strip()
        elif rest:
            out["password"] = rest[0]
    else:
        parts = line.split()
        if len(parts) < 2:
            return None
        out["email"] = parts[0].lower()
        rest = parts[1:]
        if rest and rest[-1].lower().startswith(("http://", "https://")):
            out["mail_url"] = rest.pop(-1)
        if len(rest) >= 2:
            out["password"] = rest[0]
            out["totp"] = rest[-1].replace(" ", "")
        elif rest:
            out["password"] = rest[0]
    if "@" not in out["email"]:
        return None
    return out


def parse_member_lines(raw_lines: list[str]) -> tuple[list[str], dict[str, int]]:
    """解析粘贴的成员行，支持两种格式混排：
      - 纯邮箱：a@example.com
      - 带凭证：email----password----2FA（密码本身含 ---- 也能正确解析：首段=邮箱，末段=2FA，中间全部=密码）
    带凭证的行自动写入/更新账号库（pipeline 自动登录要用），返回 (纯邮箱列表, 统计)。
    """
    emails: list[str] = []
    stats = {"imported": 0, "updated": 0, "plain": 0, "bad": 0}
    seen: set[str] = set()
    # 预处理: 裸 URL 行(无@无空格)拼回上一行 —— 兼容凭证和接码地址分两行粘贴的格式
    merged: list[str] = []
    for raw in raw_lines:
        t = str(raw).strip()
        if t.lower().startswith(("http://", "https://")) and "@" not in t and len(t.split()) == 1 and merged:
            merged[-1] = merged[-1] + " " + t
        else:
            merged.append(t)
    for raw in merged:
        line = str(raw).strip()
        if not line:
            continue
        cred = parse_cred_line(line)
        if cred:
            email = cred["email"]
            password = cred["password"]
            totp = cred["totp"]
            mail_url = cred["mail_url"]
        else:
            email = line.split()[0].lower() if line.split() else ""
            password = totp = mail_url = ""
        if "@" not in email:
            stats["bad"] += 1
            continue
        # 同一批里重复出现的邮箱：只邀请一次，但凭证行仍然照常入库/更新（后写的覆盖先写的）
        if email not in seen:
            seen.add(email)
            emails.append(email)
        if not password and not totp:
            stats["plain"] += 1
            continue
        existing = db.find_account_by_email(email)
        if existing:
            fields: dict[str, Any] = {}
            if password:
                fields["password"] = password
            if totp:
                fields["totp_secret"] = totp
            if mail_url:
                fields["mail_pickup_url"] = mail_url
            if fields:
                db.update_account(int(existing["id"]), **fields)
                stats["updated"] += 1
        else:
            db.add_account({"email": email, "password": password, "totp_secret": totp, "proxy": "auto",
                            "mail_pickup_url": mail_url})
            stats["imported"] += 1
    return emails, stats


def team_invite_now(cfg: dict[str, Any], emails: list[str], ttl_seconds: Optional[int] = None,
                    source: str = "manual", pipeline_override: bool = False) -> dict[str, Any]:
    api = build_api(cfg)
    ttl = int(ttl_seconds if ttl_seconds is not None else (cfg.get("seat_ttl_seconds") or 0))
    res = api.invite(emails, role=cfg.get("role") or "standard-user",
                     seat_type=(cfg.get("seat_type") or "prolite"), resend_emails=True)
    now = int(time.time())
    invites = {i.get("email_address", "").lower(): i for i in (res.get("account_invites") or [])}
    already = {e.lower() for e in (res.get("already_member_emails") or [])}
    errored = res.get("errored_emails") or []
    for email in emails:
        e = email.strip().lower()
        seat = db.team_find_seat(cfg["id"], e)
        fields: dict[str, Any] = {}
        cfgtype = cfg.get("seat_type") or "prolite"
        if e in invites:
            fields = {"status": "invited", "invite_id": invites[e].get("id", ""), "invite_at": now,
                      "kick_at": now + ttl if ttl > 0 else 0, "note": "已邀请", "seat_type": cfgtype}
        elif e in already:
            u = api.find_user(e)
            fields = {"status": "active", "user_id": (u or {}).get("id", ""), "accepted_at": now,
                      "kick_at": now + ttl if ttl > 0 else 0, "note": "已是成员",
                      "seat_type": (u or {}).get("seat_type") or cfgtype}
        else:
            fields = {"status": "failed", "note": json.dumps(errored)[:300]}
        if seat:
            db.team_update_seat(seat["id"], **fields)
        else:
            fields.update({"email": e, "source": source})
            db.team_add_seat(cfg["id"], fields)
        db.team_log(cfg["id"], "invite", e, f"手动邀请 {res.get('errored_emails') and '（部分失败）' or '成功'}")
        if e in invites or e in already:
            _maybe_trigger_pipeline(cfg, e, force=pipeline_override)
    return res


def team_remove_now(cfg: dict[str, Any], emails: list[str]) -> list[dict[str, Any]]:
    api = build_api(cfg)
    now = int(time.time())
    out = []
    for email in emails:
        e = email.strip().lower()
        result: dict[str, Any] = {"email": e}
        try:
            u = api.find_user(e)
            if u:
                api.remove_user(u["id"])
                result["action"] = "kicked"
            else:
                inv = api.find_invite(e)
                if inv:
                    api.cancel_invite(e)
                    result["action"] = "invite_canceled"
                else:
                    result["action"] = "not_found"
        except TeamError as exc:
            result["action"] = "error"
            result["error"] = str(exc)
        seat = db.team_find_seat(cfg["id"], e)
        if seat and result["action"] in ("kicked", "invite_canceled"):
            db.team_update_seat(seat["id"], status="kicked", kicked_at=now, note=result["action"])
            purge_pool_zombie(e)
        db.team_log(cfg["id"], result["action"], e, result.get("error", ""))
        out.append(result)
    return out


def team_schedule(cfg: dict[str, Any], email: str, *, kick_at: Optional[int] = None,
                  schedule_invite_at: Optional[int] = None, source: str = "manual",
                  ttl_seconds: Optional[int] = None) -> dict[str, Any]:
    """把邮箱加入/更新定时计划：kick_at（定时踢）或 schedule_invite_at（定时邀请）。"""
    e = email.strip().lower()
    ttl = int(ttl_seconds if ttl_seconds is not None else (cfg.get("seat_ttl_seconds") or 0))
    seat = db.team_find_seat(cfg["id"], e)
    fields: dict[str, Any] = {"source": source}
    if kick_at is not None:
        fields["kick_at"] = int(kick_at)
    if schedule_invite_at is not None:
        fields["schedule_invite_at"] = int(schedule_invite_at)
    if seat:
        db.team_update_seat(seat["id"], **fields)
        return db.team_get_seat(seat["id"]) or {}
    fields.update({"email": e, "status": "queued", "note": "定时计划"})
    sid = db.team_add_seat(cfg["id"], fields)
    db.team_log(cfg["id"], "schedule", e,
                f"kick_at={fields.get('kick_at', '')} invite_at={fields.get('schedule_invite_at', '')}")
    return db.team_get_seat(sid) or {}