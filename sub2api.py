"""sub2api 推送：把账号 token 自动推送到指定分组。

协议（来自 sub2api 源码 backend/internal/server/routes/admin.go）：
  GET  {base}/api/v1/admin/groups                       分组列表
  POST {base}/api/v1/admin/accounts/import/codex-session  导入/更新账号
      body: {contents: [session_json...], group_ids: [id], update_existing: true}
      认证: x-api-key: <管理员key>
  update_existing=true 时按账号指纹（email/account_id/token sha256）更新而非跳过，
  正好是「复活后重推」的语义。

推送不走动态代理 —— 目标是用户自己的 sub2api 服务器，不是 OpenAI。
"""
from __future__ import annotations

import json
import time
from typing import Any, Optional

import requests

import db


class Sub2APIError(Exception):
    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def _base() -> str:
    return db.get_setting("sub2api_url", "").strip().rstrip("/")


def _key() -> str:
    return db.get_setting("sub2api_key", "").strip()


def configured() -> bool:
    return bool(_base() and _key())


def _headers() -> dict[str, str]:
    return {"x-api-key": _key(), "Content-Type": "application/json", "Accept": "application/json"}


def _session() -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False  # sub2api 是自己的服务器，不走代理也不吃环境代理
    return sess


def list_groups(timeout: float = 20.0) -> list[dict[str, Any]]:
    """拉取分组列表 [{id, name, ...}]。"""
    if not configured():
        raise Sub2APIError("sub2api 未配置（先填地址和管理员 key）")
    resp = _session().get(f"{_base()}/api/v1/admin/groups", headers=_headers(),
                          params={"page": 1, "page_size": 200}, timeout=timeout)
    if resp.status_code != 200:
        raise Sub2APIError(f"获取分组失败 HTTP {resp.status_code}: {resp.text[:200]}", resp.status_code)
    data = resp.json()
    # sub2api 响应信封 {code, message, data}
    if isinstance(data, dict) and "data" in data and isinstance(data.get("data"), (list, dict)):
        data = data["data"]
    items = (data.get("items") or data.get("groups") or data.get("list")
             or (data if isinstance(data, list) else []))
    if isinstance(items, dict):
        items = list(items.values())
    out = []
    for g in items:
        if isinstance(g, dict):
            out.append({"id": g.get("id"), "name": g.get("name") or f"分组{g.get('id')}",
                        "platform": g.get("platform", "")})
    return out


def import_sessions(exports: list[dict[str, Any]], group_ids: list[int],
                    update_existing: bool = True, name: str = "",
                    timeout: float = 30.0) -> dict[str, Any]:
    """把 sub2api session JSON 推入指定分组。返回 {created, updated, failed, items}。"""
    if not configured():
        raise Sub2APIError("sub2api 未配置")
    body = {
        "contents": [json.dumps(e, ensure_ascii=False) for e in exports],
        "update_existing": bool(update_existing),
        "priority": 1,
        "concurrency": 40,
        "schedulable": True,
    }
    if group_ids:
        body["group_ids"] = [int(g) for g in group_ids]
    if name:
        body["name"] = name
    resp = _session().post(f"{_base()}/api/v1/admin/accounts/import/codex-session",
                           headers=_headers(), json=body, timeout=timeout)
    if resp.status_code != 200:
        raise Sub2APIError(f"导入失败 HTTP {resp.status_code}: {resp.text[:300]}", resp.status_code)
    data = resp.json()
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]  # {code, message, data} 信封
    return {
        "total": data.get("total", len(exports)),
        "created": data.get("created", 0),
        "updated": data.get("updated", 0),
        "failed": data.get("failed", 0),
        "items": data.get("items") or [],
        "errors": data.get("errors") or [],
    }


def list_error_accounts(platform: str = "openai", page_size: int = 100,
                        max_pages: int = 10, timeout: float = 30.0) -> list[dict[str, Any]]:
    """拉取 sub2api 里 status=error 的账号（分页）。返回 [{id,name,status,error,platform}]。"""
    if not configured():
        raise Sub2APIError("sub2api 未配置")
    out: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        resp = _session().get(f"{_base()}/api/v1/admin/accounts",
                              headers=_headers(),
                              params={"platform": platform, "status": "error",
                                      "page": page, "page_size": page_size},
                              timeout=timeout)
        if resp.status_code != 200:
            raise Sub2APIError(f"查询账号列表失败 HTTP {resp.status_code}: {resp.text[:200]}", resp.status_code)
        data = resp.json()
        if isinstance(data, dict) and isinstance(data.get("data"), (list, dict)):
            data = data["data"]
        items = (data.get("items") or data.get("accounts") or data.get("list")
                 or (data if isinstance(data, list) else []))
        if isinstance(items, dict):
            items = list(items.values())
        if not items:
            break
        for a in items:
            if not isinstance(a, dict):
                continue
            creds = a.get("credentials") if isinstance(a.get("credentials"), dict) else {}
            out.append({
                "id": a.get("id"),
                "name": a.get("name") or "",
                "email": (a.get("email") or creds.get("email") or a.get("name") or "").strip().lower(),
                "status": a.get("status") or "",
                "error": str(a.get("error_message") or a.get("error") or a.get("last_error") or "")[:300],
            })
        total = int(data.get("total") or 0) if isinstance(data, dict) else 0
        if len(items) < page_size or (total and len(out) >= total):
            break
    return out


def find_account_id(email: str, timeout: float = 15.0) -> Optional[int]:
    """按邮箱精确找 sub2api 账号 id，找不到返回 None。"""
    if not configured():
        return None
    email = (email or "").strip().lower()
    resp = _session().get(f"{_base()}/api/v1/admin/accounts", headers=_headers(),
                          params={"platform": "openai", "search": email,
                                  "page": 1, "page_size": 20}, timeout=timeout)
    if resp.status_code != 200:
        return None
    data = resp.json()
    if isinstance(data, dict) and isinstance(data.get("data"), (list, dict)):
        data = data["data"]
    items = (data.get("items") or data.get("accounts") or data.get("list")
             or (data if isinstance(data, list) else []))
    for a in (items if isinstance(items, list) else []):
        if not isinstance(a, dict):
            continue
        creds = a.get("credentials") if isinstance(a.get("credentials"), dict) else {}
        em = (a.get("email") or creds.get("email") or a.get("name") or "").strip().lower()
        if em == email:
            return a.get("id")
    return None


def reactivate_account(email: str, timeout: float = 15.0) -> bool:
    """复活推回后把 error 状态的账号翻回 active（只翻 error，不动别的状态）。"""
    aid = find_account_id(email, timeout=timeout)
    if not aid:
        return False
    resp = _session().get(f"{_base()}/api/v1/admin/accounts/{aid}", headers=_headers(), timeout=timeout)
    if resp.status_code != 200:
        return False
    data = resp.json()
    acc = data.get("data") if isinstance(data, dict) else None
    if not isinstance(acc, dict) or acc.get("status") != "error":
        return False
    r = _session().put(f"{_base()}/api/v1/admin/accounts/{aid}", headers=_headers(),
                       json={"status": "active"}, timeout=timeout)
    if r.status_code != 200:
        return False
    # error 转换会连坐 schedulable=false 且翻 active 不带回 —— 必须显式恢复调度开关
    r2 = _session().post(f"{_base()}/api/v1/admin/accounts/{aid}/schedulable", headers=_headers(),
                         json={"schedulable": True}, timeout=timeout)
    return r2.status_code == 200


# --------------------------------------------------------------------------
# 自动推送
# --------------------------------------------------------------------------
def _export_for_account(acc: dict[str, Any]) -> dict[str, Any]:
    """生成 sub2api ImportCodexSession 可接受的 session JSON（与导出页一致）。"""
    return {
        "email": acc.get("email", ""),
        "platform": "openai",
        "account_id": acc.get("chatgpt_account_id", ""),
        "chatgpt_account_id": acc.get("chatgpt_account_id", ""),
        "chatgpt_user_id": acc.get("chatgpt_user_id", ""),
        "user_id": acc.get("chatgpt_user_id", ""),
        "plan_type": acc.get("plan_type", ""),
        "organization_id": acc.get("organization_id", ""),
        "access_token": acc.get("access_token", ""),
        "refresh_token": acc.get("refresh_token", ""),
        "id_token": acc.get("id_token", ""),
        "expires_in": max(0, int(acc.get("expires_at") or 0) - int(time.time())),
        "token_type": "Bearer",
    }


def cfg_group_ids(cfg: dict) -> list[int]:
    """配置的分组 id 列表：优先读多选列 sub2api_group_ids（逗号分隔），兼容旧单选列。"""
    raw = (cfg.get("sub2api_group_ids") or "").strip()
    if raw:
        out = []
        for part in raw.split(","):
            part = part.strip()
            if part.isdigit() and int(part) not in out:
                out.append(int(part))
        if out:
            return out
    gid = int(cfg.get("sub2api_group_id") or 0)
    return [gid] if gid else []


def _group_ids_for_email(email: str) -> list[int]:
    """找该邮箱所在席位 → 配置的分组（多选）。可能跨多辆车 → 多个分组。"""
    gids: list[int] = []
    for cfg in db.team_list_configs():
        cfg_gids = cfg_group_ids(cfg)
        if not cfg_gids:
            continue
        seat = db.team_find_seat(int(cfg["id"]), email)
        if seat:
            for gid in cfg_gids:
                if gid not in gids:
                    gids.append(gid)
    return gids


def _parse_proxy_url(url: str) -> dict[str, Any]:
    """socks5://user:pass@host:port → 拆成 sub2api 代理对象字段。"""
    from urllib.parse import urlsplit, unquote
    u = urlsplit(url.strip())
    return {
        "name": url.strip(),
        "protocol": u.scheme or "socks5",
        "host": u.hostname or "",
        "port": int(u.port or 0),
        "username": unquote(u.username or ""),
        "password": unquote(u.password or ""),
    }


def create_proxy(url: str, timeout: float = 20.0) -> int:
    """在 sub2api 创建代理对象，返回 proxy_id。"""
    body = _parse_proxy_url(url)
    if not body["host"] or not body["port"]:
        raise Sub2APIError("代理 URL 缺 host/port")
    resp = _session().post(f"{_base()}/api/v1/admin/proxies", headers=_headers(),
                           json=body, timeout=timeout)
    if resp.status_code not in (200, 201):
        raise Sub2APIError(f"创建代理失败 HTTP {resp.status_code}: {resp.text[:200]}", resp.status_code)
    data = resp.json()
    if isinstance(data, dict) and isinstance(data.get("data"), dict):
        data = data["data"]
    pid = data.get("id")
    if not pid:
        raise Sub2APIError("创建代理未返回 id")
    return int(pid)


def list_proxies(timeout: float = 20.0, max_pages: int = 5) -> list[dict[str, Any]]:
    """拉 sub2api 代理池全部代理对象。"""
    out: list[dict[str, Any]] = []
    for page in range(1, max_pages + 1):
        resp = _session().get(f"{_base()}/api/v1/admin/proxies", headers=_headers(),
                              params={"page": page, "page_size": 100}, timeout=timeout)
        if resp.status_code != 200:
            break
        data = resp.json()
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            data = data["data"]
        items = (data.get("items") or data.get("proxies") or []) if isinstance(data, dict) else []
        if not items:
            break
        out.extend(x for x in items if isinstance(x, dict))
        if len(items) < 100:
            break
    return out


def bind_account_proxy(account_id: int, proxy_id: int, timeout: float = 20.0) -> bool:
    resp = _session().put(f"{_base()}/api/v1/admin/accounts/{int(account_id)}",
                          headers=_headers(), json={"proxy_id": int(proxy_id)}, timeout=timeout)
    return resp.status_code == 200


def ensure_proxy_binding(email: str) -> tuple[int, str]:
    """一一对应绑定：该邮箱已有绑定直接复用；否则取一个全新的 sid 建代理对象。
    返回 (proxy_id, sid)。sid 永久不重用 —— 即使账号下车注销，记录也保留。"""
    import random as _rnd
    import string as _st
    email = (email or "").strip().lower()
    row = db.proxy_binding_get(email)
    if row and row.get("proxy_id"):
        return int(row["proxy_id"]), row["sid"]
    # 优先从 sub2api 代理池拿闲置现货：未被我们绑定过且账号占用数为 0
    used_pids = {int(b["proxy_id"]) for b in db.proxy_binding_list(10000) if b.get("proxy_id")}
    for px in list_proxies():
        pxid = int(px.get("id") or 0)
        if not pxid or pxid in used_pids:
            continue
        if int(px.get("account_count") or 0) != 0:
            continue
        if (px.get("status") or "active") != "active":
            continue
        db.proxy_binding_upsert(email, f"pool#{pxid}", pxid, px.get("name") or "")
        return pxid, f"pool#{pxid}"
    # 池子空了 → 按模板现造（无限兜底）
    sid = row["sid"] if row else ""
    if not sid or sid.startswith("pool#"):
        for _ in range(20):
            cand = "s2a" + "".join(_rnd.choices(_st.ascii_lowercase + _st.digits, k=10))
            if not db.proxy_binding_sid_used(cand):
                sid = cand
                break
        if not sid:
            raise Sub2APIError("无法分配唯一 sid")
    tpl = db.get_setting("proxybind_template", "").strip() or DEFAULT_PROXY_TEMPLATE
    url = tpl.replace("{sid}", sid)
    pid = create_proxy(url)
    db.proxy_binding_upsert(email, sid, pid, url)
    return pid, sid


DEFAULT_PROXY_TEMPLATE = "socks5://qa7i1173906-region-US-sid-{sid}-t-30:nefsqhqq@us.arxlabs.io:3010"


def proxybind_enabled() -> bool:
    return db.get_setting("proxybind_enabled", "0").strip() == "1"


def auto_push_allowed(email: str) -> bool:
    """该邮箱所属席位所在的配置里，是否有开启「自动推送」的（拿 token 与推送解耦的总开关）。"""
    email = (email or "").strip().lower()
    for cfg in db.team_list_configs():
        if int(cfg.get("auto_push") or 0) and db.team_find_seat(int(cfg["id"]), email):
            return True
    return False


def push_account(email: str, reason: str = "") -> Optional[dict[str, Any]]:
    """把单个账号推到它所属配置的分组。无配置/无分组/无 token 则跳过。返回结果或 None。"""
    if not configured():
        return None
    email = (email or "").strip().lower()
    acc = next((a for a in db.list_accounts() if a["email"].strip().lower() == email), None)
    if not acc or not acc.get("access_token"):
        return None
    gids = _group_ids_for_email(email)
    if not gids:
        return None
    res = import_sessions([_export_for_account(acc)], gids)
    # 双保险：导入后显式恢复调度开关 —— sub2api 的 error 翻转/某些更新路径会连坐
    # schedulable=false 且不回弹，而普通 PUT 会静默吞掉这个字段，必须走专用端点
    if res.get("created") or res.get("updated"):
        try:
            reactivate_account(email)
        except Exception:  # noqa: BLE001
            pass
        # 一一对应代理绑定：每号独享一个出口 IP（sid 终身制不重用）
        if proxybind_enabled():
            try:
                pid, sid = ensure_proxy_binding(email)
                aid = find_account_id(email)
                if aid and bind_account_proxy(aid, pid):
                    for cfg in db.team_list_configs():
                        if db.team_find_seat(int(cfg["id"]), email):
                            db.team_log(int(cfg["id"]), "proxy_bind", email, f"绑定代理#{pid} sid={sid}")
                            break
            except Exception as e:  # noqa: BLE001
                for cfg in db.team_list_configs():
                    if db.team_find_seat(int(cfg["id"]), email):
                        db.team_log(int(cfg["id"]), "proxy_bind_fail", email, str(e)[:120])
                        break
    for cfg in db.team_list_configs():
        if set(cfg_group_ids(cfg)) & set(gids) and db.team_find_seat(int(cfg["id"]), email):
            db.team_log(int(cfg["id"]), "sub2api_push", email,
                        f"已推送分组#{','.join(map(str, gids))} "
                        f"(created={res['created']} updated={res['updated']} failed={res['failed']})"
                        + (f" · {reason}" if reason else ""))
    return res
