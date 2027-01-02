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


def _direct_session() -> requests.Session:
    """接码请求强制直连：trust_env=False 忽略系统代理/环境变量代理。

    macOS/Windows 上 requests 会自动读取系统代理设置，一旦走了 VPN/代理出口，
    接码服务端可能按来源 IP 拦截（403）。接码服务是自有基础设施，无需代理。
    """
    s = requests.Session()
    s.trust_env = False
    return s


def fetch_messages(email: str, timeout: float = 20.0) -> list[dict[str, Any]]:
    """拉取邮箱邮件列表（新到旧排序）。"""
    try:
        resp = _direct_session().post(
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


def _parse_received_at(m: dict[str, Any]) -> float:
    """receivedAt 'YYYY-MM-DD HH:MM:SS'（按 UTC 解析）→ epoch。失败返回 0。"""
    raw = (m.get("receivedAt") or "").strip()
    if not raw:
        return 0.0
    try:
        import calendar
        return float(calendar.timegm(time.strptime(raw, "%Y-%m-%d %H:%M:%S")))
    except (ValueError, OverflowError):
        return 0.0


def find_code_in_messages(messages: list[dict[str, Any]], min_id: int = 0,
                          since_ts: float = 0.0) -> str:
    """在邮件列表里找最新的 OpenAI 验证码（id > min_id，且如果有 since_ts 则只认其后的邮件）。"""
    for m in messages:
        if int(m.get("id") or 0) <= min_id:
            continue
        if since_ts:
            ts = _parse_received_at(m)
            if ts and ts < since_ts:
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
    # 不用 id 基线过滤：OTP 邮件可能在基线快照同一秒到达而被永久漏掉（竞态）。
    # 改用时间过滤：只认等待开始后到达的邮件（留 90 秒时钟/投递容差），避免拿到历史旧码。
    since = time.time() - 45
    deadline = time.time() + timeout
    while time.time() < deadline:
        time.sleep(interval)
        try:
            msgs = fetch_messages(email)
        except MailError as exc:
            if "不在" in str(exc) and "范围" in str(exc):
                raise MailError(f"{email} 的域名不在 CloudMail 服务范围且无其他接码通道，无法接收验证码") from exc
            log(f"      接码: {exc}（继续等待）")
            continue
        code = find_code_in_messages(msgs, since_ts=since)
        if code:
            return code
        log(f"      接码: 等待 {email} 的验证码邮件中... 已有 {len(msgs)} 封")
    raise MailError(f"等待 {email} 的验证码邮件超时（{int(timeout)}s）")

def _mail_ts_fresh(received_at: str, since_ts: float) -> bool:
    """receivedAt(ISO) 是否晚于 since_ts。解析失败按新鲜处理（宁可用不错过）。"""
    import datetime
    s = (received_at or "").strip()
    if not s:
        return True
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.timestamp() >= since_ts - 5
    except Exception:  # noqa: BLE001
        return True


_VIP_ART_RE = re.compile(r"(?is)<article>(.*?)</article>")
_VIP_TIME_RE = re.compile(r"时间[：:]\s*(20\d{2}-\d{1,2}-\d{1,2})[ T](\d{1,2}:\d{2}(?::\d{2})?)")
_ENTITY_RE = re.compile(r"&[a-z#0-9]+;", re.I)


def _vipmail_articles(html: str) -> list[tuple[float, str]]:
    """vipmail.top /m?f=html → [(epoch本地时间, 剥标签文本)]。时间解析失败 epoch=0。"""
    out = []
    for a in _VIP_ART_RE.findall(html or ""):
        epoch = 0.0
        m = _VIP_TIME_RE.search(a)
        if m:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
                try:
                    epoch = time.mktime(time.strptime(f"{m.group(1)} {m.group(2)}", fmt))
                    break
                except ValueError:
                    continue
        # 正文在 iframe srcdoc 的转义HTML里 —— 先提取反转义, 再合并元信息一起剥标签
        import html as _h
        pieces = [_h.unescape(sm.group(1)) for sm in re.finditer(r"(?is)srcdoc='(.*?)'\s*>", a)]
        pieces.append(re.sub(r"(?is)</?iframe[^>]*>", " ", a))
        txt = " ".join(pieces)
        txt = re.sub(r"(?is)<(script|style)[^>]*>.*?</>", " ", txt)
        txt = re.sub(r"<[^>]+>", " ", txt)
        txt = _ENTITY_RE.sub(" ", txt)
        txt = re.sub(r"\s+", " ", txt)
        out.append((epoch, txt))
    return out


def _vipmail_codes(html: str) -> tuple[list[tuple[float, str]], set]:
    """→ ([(epoch, 验证码)] 仅验证邮件, 全页面所有6位数集合)"""
    cands, allc = [], set()
    for epoch, txt in _vipmail_articles(html):
        codes = _CODE_RE.findall(txt)
        allc.update(codes)
        low = txt.lower()
        if ("login code" in low or "verification code" in low) and codes:
            cands.append((epoch, codes[0]))
    return cands, allc


_MAILPAGE_RE = re.compile(r"^(https?://[^/]+)/mail/([^/\s]+)/([A-Za-z0-9_\-]+)/?$")


def _normalize_pickup_url(url: str) -> str:
    """1381288 的 /mail/{email}/{key} 是给人看的 SPA 页面（HTML+JS壳，没有码），
    真正的 JSON API 是 /openapi/mail/{email}/{key}/latest，key 通用。自动转换。"""
    m = _MAILPAGE_RE.match(url.strip())
    if m:
        from urllib.parse import quote
        host, email, key = m.groups()
        if "@" in email:
            return f"{host}/openapi/mail/{quote(email, safe='')}/{key}/messages"
    return url


def _iso_epoch(s: str) -> float:
    """ISO 时间戳 → epoch, 解析失败返回 0。"""
    import datetime
    try:
        return datetime.datetime.fromisoformat((s or "").strip().replace("Z", "+00:00")).timestamp()
    except Exception:  # noqa: BLE001
        return 0.0


def wait_for_pickup_url(pickup_url: str, *, timeout: float = 150.0, interval: float = 4.0,
                        log: Optional[Callable[[str], None]] = None) -> str:
    """直连取码 API（veilimage / 1381288 openapi / ima5 mailboxes 类）：
    - 1381288 /mail/ 人类页面自动转 openapi JSON 端点
    - ima5 api/v1/mailboxes 格式: 基线排除陈旧码（等待开始时已存在的码一律拒收）
    - 1381288 openapi: message.code + receivedAt 时间过滤 + 基线双保险
    - 兜底正则扫全文（veilimage 老式）"""
    log = log or (lambda _m: None)
    pickup_url = _normalize_pickup_url(pickup_url)
    # openapi /latest 只给最新一封 —— 最新一封常是"登录通知"而非验证码,
    # OTP 压在下面永远看不见。换 /messages 列表端点全量扫
    if "/openapi/mail/" in pickup_url and pickup_url.rstrip("/").endswith("/latest"):
        pickup_url = pickup_url.rstrip("/")[:-len("/latest")] + "/messages"
    is_mailbox_api = "/api/v1/mailboxes/" in pickup_url
    deadline = time.time() + timeout
    since_ts = time.time() - 10
    baseline_codes = None
    baseline_api = None  # 首轮 poll 到的码: 等待开始时就存在的 = 陈旧码
    first_poll = True
    t0 = time.time()
    while time.time() < deadline:
        try:
            r = requests.get(pickup_url, timeout=20)
            if r.status_code == 200:
                txt = r.text or ""
                if "<article" in txt and "时间" in txt:
                    # vipmail.top HTML 信箱: 基线排除陈旧码 + 时间戳兜快速到达竞态
                    cands, allc = _vipmail_codes(txt)
                    now = time.time()
                    hit = ""
                    for epoch, code in cands:
                        fresh = (not epoch) or (epoch >= t0 - 40 and epoch <= t0 + 600)
                        if baseline_codes is not None and code not in baseline_codes:
                            if fresh:
                                hit = code  # 等待后出现的新码, 且时间戳不早于挑战
                                break
                            continue  # 延迟投递的旧挑战码 —— 拒收
                        if first_poll and epoch and epoch >= t0 - 40:
                            hit = code  # 首轮但戳在挑战后 → 极速到达的当次码
                            break
                    if first_poll:
                        baseline_codes = set(allc)
                        first_poll = False
                    if hit:
                        log(f"pickup_url(vipmail) 接码成功: {hit}")
                        return hit
                    time.sleep(interval)
                    continue
                try:
                    j = r.json()
                except ValueError:
                    j = None
                if isinstance(j, dict):
                    if is_mailbox_api or (isinstance(j.get("code"), str) and ("success" in j or "login_url" in j)):
                        # 顶层code+success形态(ima5/nexlei等) + receler嵌套形态:
                        #  ima5/52dfd: {"code":"no_code"|6位码} 顶层, 无时间戳 → 基线排除
                        #  nexlei:     {"success":bool,"code":""|6位码,"login_url":...} 同形 → 基线排除
                        #  receler:    {"data":{"code","received_at"}} 嵌套, 有时间戳 → 时效优先
                        d = j.get("data")
                        if not isinstance(d, dict):
                            d = j
                        code = str(d.get("code") or "").strip()
                        ts = str(d.get("received_at") or d.get("receivedAt") or "")
                        if baseline_api is None:
                            baseline_api = code if _CODE_RE.fullmatch(code) else ""
                            if baseline_api:
                                log(f"mailbox-api 基线陈旧码 {baseline_api}, 等待新码")
                            first_poll = False
                        if _CODE_RE.fullmatch(code):
                            accept = False
                            if ts:
                                # 时效+基线双保险: 通道方时钟可能有偏(实测出现过未来时间戳),
                                # 首轮就在的码即使时间戳"新鲜"也不可尽信
                                epoch = _iso_epoch(ts)
                                accept = bool(epoch) and epoch >= t0 - 40 and code != baseline_api
                            else:
                                accept = code != baseline_api
                            if accept:
                                log(f"pickup_url(mailbox-api) 接码成功: {code}")
                                return code
                        time.sleep(interval)
                        continue
                    msgs = j.get("messages")
                    if isinstance(msgs, list):
                        # 1381288 openapi /messages: 全量扫描, 认挑战后到达的验证类邮件
                        best = (0.0, "")
                        for mi in msgs:
                            if not isinstance(mi, dict):
                                continue
                            subj = str(mi.get("subject") or "")
                            sender = str(mi.get("sender") or "")
                            code = str(mi.get("code") or "").strip()
                            if not _CODE_RE.fullmatch(code):
                                # 正文兜底只限验证类邮件, 防"登录通知"等无关邮件误命中
                                if re.search(r"(?i)login code|verification|otp", subj) or "otp@" in sender:
                                    body = " ".join(str(mi.get(k) or "") for k in ("preview", "bodyText", "text"))
                                    found = _CODE_RE.findall(body)
                                    code = found[0] if found else ""
                                else:
                                    code = ""
                            if not code:
                                continue
                            epoch = _iso_epoch(str(mi.get("receivedAt") or ""))
                            if not epoch or epoch < t0 - 40:
                                continue  # 无时间戳不敢用 / 挑战前的陈旧码
                            if epoch > best[0]:
                                best = (epoch, code)
                        if best[1]:
                            log(f"pickup_url(openapi) 接码成功: {best[1]}")
                            return best[1]
                        time.sleep(interval)
                        continue
                    msg = j.get("message")
                    if isinstance(msg, dict):
                        # 1381288 openapi/mail 格式
                        # 基线必须先于时效过滤捕获: 首轮躺着的码=陈旧, 与时效无关
                        code = str(msg.get("code") or "").strip()
                        if baseline_api is None:
                            baseline_api = code if _CODE_RE.fullmatch(code) else ""
                        if not _mail_ts_fresh(str(msg.get("receivedAt") or ""), since_ts):
                            time.sleep(interval)
                            continue
                        if _CODE_RE.fullmatch(code):
                            if code == baseline_api:
                                time.sleep(interval)
                                continue  # 首轮就在的码 —— 陈旧拒收
                            log(f"pickup_url 接码成功: {code}")
                            return code
                        body = " ".join(str(msg.get(k) or "") for k in ("subject", "preview", "text", "body"))
                        codes = _CODE_RE.findall(body)
                        if codes:
                            log(f"pickup_url 接码成功: {codes[0]}")
                            return codes[0]
                        time.sleep(interval)
                        continue
                    txt = txt + " " + str(j.get("code") or "") + " " + str(j.get("data") or "")
                codes = _CODE_RE.findall(txt)
                if codes:
                    log(f"pickup_url 接码成功: {codes[0]}")
                    return codes[0]
        except requests.RequestException as exc:
            log(f"      pickup_url 接码: {str(exc)[:100]}（继续等待）")
        time.sleep(interval)
    raise MailError(f"pickup_url 等待验证码超时（{int(timeout)}s）")


def wait_for_code_smart(acc: dict, *, timeout: float = 150.0,
                        log: Optional[Callable[[str], None]] = None) -> str:
    """按账号凭证自动选接码通道：IMAP OAuth（outlook）> pickup_url（veilimage）> CloudMail。"""
    log = log or (lambda _m: None)
    email = acc["email"]
    cid = (acc.get("mail_client_id") or "").strip()
    crt = (acc.get("mail_refresh_token") or "").strip()
    purl = (acc.get("mail_pickup_url") or "").strip()
    if cid and crt:
        import imap_mail
        log("接码通道: IMAP (outlook oauth)")
        return imap_mail.wait_for_code_imap(email, cid, crt, timeout=timeout, since_ts=time.time() - 10, log=log)
    if purl:
        log("接码通道: pickup_url (直连API)")
        return wait_for_pickup_url(purl, timeout=timeout, log=log)
    log("接码通道: CloudMail")
    return wait_for_code(email, timeout=timeout, log=log)

