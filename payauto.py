"""高级席位自动支付（抓包协议化复刻）。

链路（付款高级席位以及删卡流程.har 实证）:
  1. POST /backend-api/subscriptions/update/preview  → amount_due（金额确认点）
  2. (需要新卡时) POST /backend-api/payments/payment_method → client_secret(seti)
     POST api.stripe.com/v1/setup_intents/{id}/confirm  → 卡直连 stripe（无3DS则直接succeeded）
     POST /backend-api/payments/payment_method/{pm}/finalize → 卡入库
  3. POST /backend-api/subscriptions/update → 扣款执行

设计原则：preview 和 execute 分离，金额必须经人确认后才执行。
"""
from __future__ import annotations

import time
import uuid
from typing import Any, Optional

import requests

STRIPE_PK = "pk_live_51HOrSwC6h1nxGoI3lTAgRjYVrz4dU3fVOabyCcKR3pbEJguCVAlqCxdxCUvoRh1XWwRacViovU3kLKvpkjh7IqkW00iXQsjo3n"
STRIPE_CONFIRM = "https://api.stripe.com/v1/setup_intents/{sid}/confirm"


class PayError(Exception):
    def __init__(self, message: str, need_action: bool = False):
        super().__init__(message)
        self.need_action = need_action  # 3DS 等需要人工介入


def _flow_ids() -> tuple[str, str]:
    return str(uuid.uuid4()), str(uuid.uuid4())


def get_subscription(api: Any, account_id: str) -> dict[str, Any]:
    """当前订阅状态（现有席位数量、套餐、默认卡）。"""
    return api._req("GET", "/subscriptions", params={"account_id": account_id})


def preview_update(api: Any, account_id: str, default_qty: int, prolite_qty: int) -> dict[str, Any]:
    """金额预览。返回 {amount_due, currency, flow_id, mutation_attempt_id, raw}。"""
    fid, mid = _flow_ids()
    body = {
        "flow_id": fid,
        "mutation_attempt_id": mid,
        "updated_seat_quantities": [
            {"seat_type": "default", "quantity": int(default_qty)},
            {"seat_type": "prolite", "quantity": int(prolite_qty)},
        ],
        "auto_apply_seats_promo": True,
        "account_id": account_id,
    }
    data = api._req("POST", "/subscriptions/update/preview", json_body=body)
    ad = data.get("amount_due") or {}
    return {
        "amount": ad.get("amount", 0),
        "tax": ad.get("tax_amount", 0),
        "currency": data.get("currency") or "usd",
        "card": (data.get("default_payment_method") or {}),
        "flow_id": fid,
        "mutation_attempt_id": mid,
        "raw": data,
    }


def execute_update(api: Any, account_id: str, default_qty: int, prolite_qty: int,
                   flow_id: str, mutation_attempt_id: str,
                   payment_method_id: Optional[str] = None) -> dict[str, Any]:
    """执行扣款。payment_method_id 为空走默认卡。"""
    body: dict[str, Any] = {
        "flow_id": flow_id,
        "mutation_attempt_id": mutation_attempt_id,
        "updated_seat_quantities": [
            {"seat_type": "default", "quantity": int(default_qty)},
            {"seat_type": "prolite", "quantity": int(prolite_qty)},
        ],
        "auto_apply_seats_promo": True,
        "proration_quote_id": None,
        "account_id": account_id,
    }
    if payment_method_id:
        body["payment_method_id"] = payment_method_id
    return api._req("POST", "/subscriptions/update", json_body=body)


# ── 加卡三连 ─────────────────────────────────────────────────

def create_setup_intent(api: Any, account_id: str) -> str:
    """返回 stripe client_secret (seti_xxx_secret_yyy)。"""
    data = api._req("POST", "/payments/payment_method",
                    json_body={"account_id": account_id, "caller_surface": "workspace_billing_settings"})
    secret = data.get("client_secret") or ""
    if not secret:
        raise PayError(f"setup_intent 创建失败: {str(data)[:200]}")
    return secret


def _stripe_session(proxy: Optional[str] = None):
    """curl_cffi Chrome TLS 指纹 —— 裸 python-requests 的 TLS 特征在 Stripe 门神眼里一眼机器人。"""
    from curl_cffi import requests as creq
    s = creq.Session(impersonate="chrome")
    if proxy:
        s.proxies = {"http": proxy, "https": proxy}
    return s


_STRIPE_HEADERS = {"content-type": "application/x-www-form-urlencoded",
                   "origin": "https://js.stripe.com", "referer": "https://js.stripe.com/"}


def _stripe_err(data: dict) -> "PayError":
    err = data.get("error") or {}
    detail = err.get("message") or str(data)[:200]
    extras = []
    if err.get("decline_code"):
        extras.append(f"decline_code={err['decline_code']}")
    if err.get("type"):
        extras.append(f"type={err['type']}")
    if extras:
        detail = f"{detail} ({', '.join(extras)})"
    return PayError(f"stripe 拒绝: {detail}")


def stripe_confirm_card(client_secret: str, card: dict[str, str], proxy: Optional[str] = None) -> str:
    """按真实浏览器抓包复刻的绑卡确认 (新支付抓包.har 实证):
    ① GET elements/sessions 用 seti client_secret 换真 elements_session_id/config_id
       —— 伪造 session 标识 Radar 一验就穿, 这是之前 generic_decline 的真凶
    ② confirm 单步内嵌 payment_method_data (浏览器就是这么发的, 无需 tokenize 分离)
    """
    import secrets as _sec
    seti_id = client_secret.split("_secret_")[0]
    s = _stripe_session(proxy)
    guid = str(uuid.uuid4()) + _sec.token_hex(3)
    muid = str(uuid.uuid4()) + _sec.token_hex(3)
    sid = str(uuid.uuid4()) + _sec.token_hex(3)
    csid = str(uuid.uuid4())  # = stripe_js_id, elements 和 confirm 共用同一实例id

    # ① elements/sessions —— 换取服务端认可的真实会话标识
    r = s.get("https://api.stripe.com/v1/elements/sessions", params={
        "_stripe_version": "2025-03-31.basil",
        "browser_timezone": "Asia/Shanghai",
        "client_secret": client_secret,
        "elements_init_source": "stripe.elements",
        "expand[0]": "payment_method_preference.setup_intent.payment_method",
        "key": STRIPE_PK,
        "locale": "en",
        "referrer_host": "admin.openai.com",
        "stripe_js_id": csid,
        "type": "setup_intent",
    }, headers={"origin": "https://js.stripe.com", "referer": "https://js.stripe.com/"}, timeout=30)
    try:
        ej = r.json()
    except ValueError:
        raise PayError(f"elements/sessions 非 JSON HTTP {r.status_code}: {r.text[:200]}")
    if r.status_code >= 400:
        raise _stripe_err(ej)
    es_id = str(ej.get("session_id") or "")
    es_cfg = str(ej.get("config_id") or "")
    if not es_id:
        raise PayError(f"elements/sessions 未返回 session_id: {str(ej)[:200]}")

    # ② confirm —— 47/48 字段与抓包逐一对齐 (仅缺 hcaptcha_token)
    attr_pairs = {
        "client_session_id": csid,
        "elements_session_config_id": es_cfg,
        "elements_session_id": es_id,
        "merchant_integration_additional_elements][0": "payment",
        "merchant_integration_additional_elements][1": "address",
        "merchant_integration_source": "elements",
        "merchant_integration_subtype": "payment-element",
        "merchant_integration_version": "2021",
        "payment_intent_creation_flow": "standard",
        "payment_method_selection_flow": "merchant_specified",
    }
    form: dict[str, str] = {}
    for k, v in attr_pairs.items():
        form[f"client_attribution_metadata[{k}]"] = v
        form[f"payment_method_data[client_attribution_metadata][{k}]"] = v
    form.update({
        "_stripe_version": "2025-03-31.basil",
        "use_stripe_sdk": "true",
        "radar_options[had_webmcp_usage]": "false",
        "payment_method_data[guid]": guid,
        "payment_method_data[muid]": muid,
        "payment_method_data[sid]": sid,
        "return_url": "https://admin.openai.com/workspace/billing",
        "payment_method_data[allow_redisplay]": "always",
        "payment_method_data[billing_details][name]": card.get("name") or "card holder",
        "payment_method_data[billing_details][address][line1]": card.get("line1") or "",
        "payment_method_data[billing_details][address][city]": card.get("city") or "",
        "payment_method_data[billing_details][address][country]": card.get("country") or "US",
        "payment_method_data[billing_details][address][postal_code]": card.get("postal_code") or "",
        "payment_method_data[billing_details][address][state]": card.get("state") or "",
        "payment_method_data[billing_details][phone]": card.get("phone") or "",
        "payment_method_data[type]": "card",
        "payment_method_data[card][number]": card["number"].replace(" ", ""),
        "payment_method_data[card][cvc]": card["cvc"],
        "payment_method_data[card][exp_year]": str(card["exp_year"])[-2:],
        "payment_method_data[card][exp_month]": str(card["exp_month"]).zfill(2),
        "payment_method_data[pasted_fields]": "number",
        "payment_method_data[payment_user_agent]": "stripe.js/409dbefc85; stripe-js-v3/409dbefc85; payment-element",
        "payment_method_data[referrer]": "https://admin.openai.com",
        "payment_method_data[time_on_page]": str(15000 + int(_sec.token_hex(2), 16) % 25000),
        "key": STRIPE_PK,
        "client_secret": client_secret,
        "expected_payment_method_type": "card",
    })
    resp = s.post(STRIPE_CONFIRM.format(sid=seti_id), data=form, timeout=30, headers=_STRIPE_HEADERS)
    try:
        data = resp.json()
    except ValueError:
        raise PayError(f"stripe confirm 非 JSON 响应 HTTP {resp.status_code}: {resp.text[:200]}")
    if resp.status_code >= 400:
        raise _stripe_err(data)
    status = data.get("status")
    if status == "succeeded":
        pm = data.get("payment_method")
        if isinstance(pm, dict):
            pm = pm.get("id")
        if not pm:
            raise PayError("confirm succeeded 但无 payment_method id")
        return str(pm)
    if status == "requires_action":
        raise PayError("该卡触发 3DS 验证, 需要人工介入(半自动)", need_action=True)
    raise PayError(f"confirm 状态异常: {status} {str(data)[:200]}")




def finalize_card(api: Any, account_id: str, pm_id: str, setup_intent_id: str) -> str:
    """卡入库到 workspace。返回 canonical pm id。"""
    data = api._req("POST", f"/payments/payment_method/{pm_id}/finalize",
                    json_body={"setup_intent_id": setup_intent_id, "account_id": account_id,
                               "caller_surface": "workspace_billing_settings"})
    if data.get("status") != "added":
        raise PayError(f"finalize 异常: {str(data)[:200]}")
    return str(data.get("canonical_payment_method_id") or pm_id)


def add_card(api: Any, account_id: str, card: dict[str, str], proxy: Optional[str] = None) -> str:
    """加卡全链路: setup_intent → stripe confirm → finalize。返回 canonical pm id。"""
    secret = create_setup_intent(api, account_id)
    seti_id = secret.split("_secret_")[0]
    pm = stripe_confirm_card(secret, card, proxy=proxy)
    time.sleep(1.0)  # stripe 到账有毫秒级传播窗口, 急调 finalize 偶发 404
    return finalize_card(api, account_id, pm, seti_id)


# ── 卡管理: 列表 / 默认卡 / 备用卡 / 删除 ──────────────────────
# HAR 里这些操作走的是 admin.openai.com (x-admin-portal-* 链),
# backend-api 下的同名端点接受普通 AT, 功能等价。

def list_payment_methods(api: Any, account_id: str) -> dict[str, Any]:
    """列出 workspace 全部已绑卡。返回完整响应:
    {payment_methods:[...], default_payment_method_id, backup_payment_method_enabled, ...}"""
    data = api._req("GET", "/payments/payment_methods", params={"account_id": account_id})
    return data if isinstance(data, dict) else {"payment_methods": data if isinstance(data, list) else []}


def set_default_card(api: Any, account_id: str, pm_id: str) -> dict[str, Any]:
    """设默认卡。"""
    return api._req("POST", "/payments/payment_method/default",
                    json_body={"payment_method_id": pm_id, "account_id": account_id})


def set_backup_card(api: Any, account_id: str, pm_id: str, enabled: bool = True) -> dict[str, Any]:
    """设备用卡 (enabled=False 取消备用)。"""
    return api._req("POST", "/payments/payment_method/backup",
                    json_body={"payment_method_id": pm_id, "account_id": account_id, "enabled": enabled})


def delete_card(api: Any, account_id: str, pm_id: str) -> dict[str, Any]:
    """删卡。"""
    return api._req("DELETE", f"/payments/payment_method/{pm_id}",
                    params={"account_id": account_id})
