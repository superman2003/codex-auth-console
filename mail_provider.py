"""Cloudmail 接码：轮询指定邮箱收件箱，提取 OpenAI 邮箱验证码。

接口（用户提供）：
    POST {CLOUDMAIL_URL}
    Authorization: Bearer {CLOUDMAIL_TOKEN}
    {"email": "xxx@yyy"}
    -> {"ok":true,"messages":[{"id":N,"from":"noreply@tm.openai.com","subject":"...",
        "text":"","content":"<html>...","receivedAt":"YYYY-MM-DD HH:MM:SS"}, ...]}

验证码提取：邮件是 HTML，剥掉标签/样式后正文里唯一的 6 位数字就是验证码
（HTML 里的 #202123/#353740 等是 CSS 颜色值，剥标签后不会出现）。
环境变量可覆盖：CLOUDMAIL_URL / CLOUDMAIL_TOKEN。
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Callable, Optional

import requests

CLOUDMAIL_URL = os.environ.get("CLOUDMAIL_URL", "http://146.56.102.18:20201/api/cloudmail/messages")
CLOUDMAIL_TOKEN = os.environ.get("CLOUDMAIL_TOKEN", "cmr_96fc3ae7c137ffff49a1130993bb903b265f994d8e0e5c3b")

_TAG_RE = re.compile(r"<[^>]+>")
_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
_VERIFY_SUBJECT_RE = re.compile(r"verification code", re.I)
_OPENAI_FROM_RE = re.compile(r"openai\.com", re.I)


class MailError(Exception):
    pass


def fetch_messages(email: str, timeout: float = 20.0) -> list[dict[str, Any]]:
    """拉取邮箱邮件列表（新到旧排序）。"""
    try:
        resp = requests.post(
            CLOUDMAIL_URL,
            headers={"Authorization": f"Bearer {CLOUDMAIL_TOKEN}", "Content-Type": "application/json"},
            json={"email": email.strip()}, timeout=timeout,
        )
    except requests.RequestException as exc:
        raise MailError(f"接码 API 请求失败: {exc}") from exc
    if resp.status_code >= 400:
        raise MailError(f"接码 API HTTP {resp.status_code}: {resp.text[:200]}")
    data = resp.json()
    if not data.get("ok", True):
        raise MailError(f"接码 API 返回失败: {str(data)[:200]}")
    return data.get("messages") or []


def extract_code(content: str) -> str:
    """从邮件 HTML/文本里提取 6 位验证码。剥标签后正文里唯一的 6 位数字即验证码。"""
    text = _TAG_RE.sub(" ", re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", content or ""))
    text = re.sub(r"&[a-z#0-9]+;", " ", text)
    codes = _CODE_RE.findall(text)
    return codes[0] if codes else ""


def find_code_in_messages(messages: list[dict[str, Any]], min_id: int = 0) -> str:
    """在邮件列表里找最新的 OpenAI 验证码（id > min_id 的新邮件优先）。"""
    for m in messages:
        if int(m.get("id") or 0) <= min_id:
            continue
        subj = m.get("subject") or ""
        sender = m.get("from") or ""
        if not (_VERIFY_SUBJECT_RE.search(subj) or (_OPENAI_FROM_RE.search(sender) and "code" in subj.lower())):
            continue
        code = extract_code((m.get("content") or "") + " " + (m.get("text") or ""))
        if code:
            return code
    return ""


def wait_for_code(email: str, *, timeout: float = 120.0, interval: float = 3.0,
                  log: Optional[Callable[[str], None]] = None) -> str:
    """发送 OTP 后调用：先记录当前最新邮件 id 作为基线，然后轮询等新验证码邮件。"""
    log = log or (lambda _m: None)
    baseline = 0
    try:
        msgs = fetch_messages(email)
        baseline = max((int(m.get("id") or 0) for m in msgs), default=0)
    except MailError:
        pass  # 基线拿不到就从 0 开始，不过滤
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(interval)
        try:
            msgs = fetch_messages(email)
        except MailError as exc:
            log(f"      接码: {exc}（继续等待）")
            continue
        code = find_code_in_messages(msgs, min_id=baseline)
        if code:
            return code
        log(f"      接码: 等待 {email} 的验证码邮件中... 已有 {len(msgs)} 封")
    raise MailError(f"等待 {email} 的验证码邮件超时（{int(timeout)}s）")
