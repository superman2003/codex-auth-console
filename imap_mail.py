"""Outlook IMAP OAuth2 接码：直连 outlook.office365.com 收 OpenAI 验证码。

凭证来源：批量 outlook 号自带的 mailbox 信息（client_id + refresh_token）。
  client_id 9e5f94bc-e8a4-4e73-b8be-63364c29d753 是公开桌面客户端（Thunderbird 系），无需 secret。

流程：
  1. refresh_token → access_token（login.microsoftonline.com，scope=IMAP.AccessAsUser.All）
  2. IMAP XOAUTH2 登录 outlook.office365.com:993
  3. 轮询 INBOX 里 OpenAI 验证码邮件，提取 6 位数字

注意：IMAP 直连不走代理（访问的是微软不是 OpenAI，无关联风险）。
"""
from __future__ import annotations

import imaplib
import re
import time
from typing import Any, Callable, Optional

import requests

TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
IMAP_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
IMAP_HOST = "outlook.office365.com"
IMAP_PORT = 993

_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
_TAG_RE = re.compile(r"<[^>]+>")


class IMAPError(Exception):
    pass


def get_access_token(client_id: str, refresh_token: str, timeout: float = 20.0) -> str:
    try:
        r = requests.post(TOKEN_URL, data={
            "client_id": client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "scope": IMAP_SCOPE,
        }, timeout=timeout)
    except requests.RequestException as exc:
        raise IMAPError(f"token 请求失败: {exc}") from exc
    if r.status_code != 200:
        raise IMAPError(f"token 刷新 HTTP {r.status_code}: {r.text[:200]}")
    tok = r.json().get("access_token") or ""
    if not tok:
        raise IMAPError("token 响应缺 access_token")
    return tok


def _xoauth2_string(email: str, access_token: str) -> str:
    return f"user={email}\x01auth=Bearer {access_token}\x01\x01"


def _extract_text(msg_bytes: bytes) -> str:
    raw = msg_bytes.decode("utf-8", "replace")
    raw = _TAG_RE.sub(" ", raw)
    return re.sub(r"\s+", " ", raw)


def fetch_latest_code(email: str, client_id: str, refresh_token: str,
                      since_ts: float = 0, timeout: float = 25.0) -> str:
    """连一次 IMAP，取最新一封 OpenAI 验证码邮件的 6 位码。取不到返回空。"""
    access_token = get_access_token(client_id, refresh_token)
    imap = imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT, timeout=timeout)
    try:
        typ, _ = imap.authenticate("XOAUTH2", lambda _: _xoauth2_string(email, access_token))
        if typ != "OK":
            raise IMAPError("XOAUTH2 认证失败")
        imap.select("INBOX", readonly=True)
        # OpenAI 验证码邮件来自 noreply@tm.openai.com / openai.com，按日期倒序拿最近 15 封扫
        typ, data = imap.search(None, '(FROM "openai")')
        if typ != "OK" or not data or not data[0]:
            typ, data = imap.search(None, "ALL")
        if typ != "OK" or not data or not data[0]:
            return ""
        ids = data[0].split()[-15:]  # 最新 15 封
        best_code, best_time = "", 0.0
        for mid in reversed(ids):
            typ, msg_data = imap.fetch(mid, "(INTERNALDATE BODY.PEEK[TEXT])")
            if typ != "OK" or not msg_data:
                continue
            body = b""
            msg_time = 0.0
            for part in msg_data:
                if isinstance(part, tuple):
                    body += part[1] if isinstance(part[1], bytes) else b""
                    import email.utils
                    m = re.search(rb"INTERNALDATE \"([^\"]+)\"", part[0] if isinstance(part[0], bytes) else b"")
                    if m:
                        dt = email.utils.parsedate_to_datetime(m.group(1).decode("ascii", "replace"))
                        if dt:
                            msg_time = dt.timestamp()
            if since_ts and msg_time and msg_time < since_ts - 30:
                continue
            text = _extract_text(body)
            if "verification" not in text.lower() and "验证码" not in text:
                if "openai" not in text.lower():
                    continue
            m2 = _CODE_RE.findall(text)
            if m2 and msg_time >= best_time:
                best_code, best_time = m2[0], msg_time
        return best_code
    finally:
        try:
            imap.logout()
        except Exception:  # noqa: BLE001
            pass


def wait_for_code_imap(email: str, client_id: str, refresh_token: str, *,
                       timeout: float = 150.0, interval: float = 5.0,
                       since_ts: float = 0,
                       log: Optional[Callable[[str], None]] = None) -> str:
    """轮询 IMAP 等新验证码。since_ts 之前的邮件忽略（避免拿到旧码）。"""
    log = log or (lambda _m: None)
    deadline = time.time() + timeout
    last_err = ""
    while time.time() < deadline:
        try:
            code = fetch_latest_code(email, client_id, refresh_token, since_ts=since_ts)
            if code:
                log(f"IMAP 接码成功: {code}")
                return code
        except IMAPError as exc:
            last_err = str(exc)[:120]
            log(f"IMAP 接码: {last_err}（继续等待）")
        except (imaplib.IMAP4.error, OSError) as exc:
            last_err = str(exc)[:120]
            log(f"IMAP 接码: 连接异常 {last_err}（继续等待）")
        time.sleep(interval)
    raise IMAPError(f"等待 {email} 的 IMAP 验证码邮件超时（{timeout:.0f}s）{': ' + last_err if last_err else ''}")
