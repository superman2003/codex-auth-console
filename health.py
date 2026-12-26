"""Token 测活与邀请接受（纯协议，对齐 sub2api openai_quota_service）。

测活：GET /backend-api/wham/usage
  200 = token 有效（附带 5h/7d 额度、plan、credits 信息）
  401 = token 失效（过期/被撤销）→ 需要刷新或重新授权
接受邀请：POST /backend-api/accounts/{ws}/invites/accept（空 body）
  被邀请号用自己的 access_token 调，无需读邀请邮件。
"""
from __future__ import annotations

import time
from typing import Any, Optional

import requests

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0")
BASE = "https://chatgpt.com/backend-api"


class HealthError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def _session(proxy: Optional[str]) -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False
    if proxy:
        sess.proxies = {"http": proxy, "https": proxy}
    return sess


def codex_headers(access_token: str, chatgpt_account_id: str = "") -> dict[str, str]:
    """对齐 sub2api buildCodexCommonHeaders。"""
    return {
        "authorization": "Bearer " + access_token,
        "chatgpt-account-id": chatgpt_account_id,
        "openai-beta": "codex-1",
        "oai-language": "zh-CN",
        "originator": "Codex Desktop",
        "accept": "application/json",
        "user-agent": UA,
    }


def check_usage(access_token: str, chatgpt_account_id: str = "",
                proxy: Optional[str] = None, timeout: float = 20.0) -> dict[str, Any]:
    """测活 + 额度查询。返回 {ok, status, plan_type, email, primary, secondary, credits, raw}。"""
    sess = _session(proxy)
    resp = None
    last_exc: Optional[Exception] = None
    for attempt in range(3):  # 住宅代理抖动重试，丢弃死连接退避 1s/2s
        try:
            resp = sess.get(f"{BASE}/wham/usage", headers=codex_headers(access_token, chatgpt_account_id),
                            timeout=timeout)
            break
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < 2:
                try:
                    sess.close()
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(1.0 + attempt)
    if resp is None:
        raise HealthError(f"网络请求失败（已重试 3 次）: {last_exc}") from last_exc
    out: dict[str, Any] = {"status": resp.status_code, "ok": resp.status_code == 200, "checked_at": int(time.time())}
    if resp.status_code != 200:
        out["error"] = resp.text[:240]
        return out
    try:
        d = resp.json()
    except ValueError:
        out["ok"] = False
        out["error"] = "响应不是 JSON"
        return out
    rl = d.get("rate_limit") or {}

    def win(w: Any) -> dict[str, Any]:
        if not isinstance(w, dict):
            return {}
        return {
            "used_percent": w.get("used_percent"),
            "reset_after_seconds": w.get("reset_after_seconds"),
            "limit_window_seconds": w.get("limit_window_seconds"),
        }

    out.update({
        "email": d.get("email") or "",
        "plan_type": d.get("plan_type") or "",
        "account_id": d.get("account_id") or "",
        "limit_reached": bool(rl.get("limit_reached")),
        "primary": win(rl.get("primary_window")),
        "secondary": win(rl.get("secondary_window")),
        "credits": d.get("credits") or {},
    })
    return out


def accept_invite(access_token: str, workspace_id: str,
                  proxy: Optional[str] = None, timeout: float = 30.0) -> dict[str, Any]:
    """被邀请号接受团队邀请：POST /accounts/{ws}/invites/accept（空 body，Bearer=子号 token）。"""
    sess = _session(proxy)
    headers = {
        "accept": "*/*",
        "authorization": "Bearer " + access_token,
        "content-type": "application/json",
        "oai-language": "zh-CN",
        "origin": "https://chatgpt.com",
        "referer": "https://chatgpt.com/",
        "user-agent": UA,
    }
    resp = None
    last_exc: Optional[Exception] = None
    for attempt in range(3):
        try:
            resp = sess.post(f"{BASE}/accounts/{workspace_id}/invites/accept",
                             headers=headers, data="", timeout=timeout)
            break
        except requests.RequestException as exc:
            last_exc = exc
            if attempt < 2:
                try:
                    sess.close()
                except Exception:  # noqa: BLE001
                    pass
                time.sleep(1.0 + attempt)
    if resp is None:
        raise HealthError(f"网络请求失败（已重试 3 次）: {last_exc}") from last_exc
    if resp.status_code >= 400:
        raise HealthError(f"接受邀请失败（HTTP {resp.status_code}）: {resp.text[:240]}", status=resp.status_code)
    try:
        return resp.json() if resp.text else {"ok": True}
    except ValueError:
        return {"ok": True, "raw": resp.text[:300]}
