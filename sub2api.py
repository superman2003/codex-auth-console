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
                    proxy_id: Optional[int] = None,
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
    if proxy_id:
        body["proxy_id"] = int(proxy_id)  # 导入时直接绑代理, 无需 accounts 读写权限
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


def delete_account(email: str, timeout: float = 15.0) -> bool:
    """按邮箱删除 sub2api 账号（踢出席位后的僵尸清理）。未配置/找不到/失败返回 False。"""
    if not configured():
        return False
    try:
        aid = find_account_id(email, timeout=timeout)
        if not aid:
            return False
        resp = _session().delete(f"{_base()}/api/v1/admin/accounts/{int(aid)}",
                                 headers=_headers(), timeout=timeout)
        return resp.status_code == 200
    except Exception:  # noqa: BLE001
        return False


def set_schedulable(account_id: int, timeout: float = 15.0) -> bool:
    """POST /accounts/:id/schedulable 显式开调度。scope key 也放行此端点。"""
    try:
        r = _session().post(f"{_base()}/api/v1/admin/accounts/{int(account_id)}/schedulable",
                            headers=_headers(), json={"schedulable": True}, timeout=timeout)
        return r.status_code == 200
    except Exception:  # noqa: BLE001
        return False


def clear_temp_unschedulable(account_id: int, timeout: float = 15.0) -> bool:
    """DELETE /accounts/:id/temp-unschedulable 清 401 冷却期（需全权限 key；scope key 403 静默失败）。"""
    try:
        r = _session().delete(f"{_base()}/api/v1/admin/accounts/{int(account_id)}/temp-unschedulable",
                              headers=_headers(), timeout=timeout)
        return r.status_code == 200
    except Exception:  # noqa: BLE001
        return False


def ensure_enabled_by_id(account_id, timeout: float = 15.0) -> bool:
    """按 id 强制启用: status→active(若非active) + schedulable + 清冷却。"""
    aid = int(account_id)
    ok = True
    resp = _session().get(f"{_base()}/api/v1/admin/accounts/{aid}", headers=_headers(), timeout=timeout)
    if resp.status_code == 200:
        acc = resp.json().get("data") or {}
        if acc.get("status") != "active":
            r = _session().put(f"{_base()}/api/v1/admin/accounts/{aid}", headers=_headers(),
                               json={"status": "active"}, timeout=timeout)
            ok = ok and r.status_code == 200
    else:
        ok = False
    clear_temp_unschedulable(aid)
    r2 = _session().post(f"{_base()}/api/v1/admin/accounts/{aid}/schedulable", headers=_headers(),
                         json={"schedulable": True}, timeout=timeout)
    return ok and r2.status_code == 200


def ensure_account_enabled(email: str, timeout: float = 15.0) -> bool:
    """推送后兜底: 无论账号什么状态, 强制翻回 active + schedulable + 清冷却。
    覆盖 reactivate_account 漏掉的 active-but-unschedulable 情形。"""
    aid = find_account_id(email, timeout=timeout)
    if not aid:
        return False
    return ensure_enabled_by_id(aid, timeout=timeout)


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
    clear_temp_unschedulable(aid)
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


def _mother_for_email(email: str) -> str:
    """找该邮箱所在席位配置的母号邮箱(配置名首段, 形如 'xxx@icloud.com 2027/1/1 ..')。"""
    email = (email or "").strip().lower()
    for cfg in db.team_list_configs():
        try:
            if db.team_find_seat(int(cfg["id"]), email):
                head = (cfg.get("name") or "").strip().split()
                if head and "@" in head[0]:
                    return head[0].lower()
        except Exception:  # noqa: BLE001
            continue
    return ""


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
    """一一对应绑定的代理分配决策:
    ① 本地映射(email→proxy_id)有记录 → 复用同一个
    ② key 有 accounts 读权限且账号已绑 proxy_id → 采纳入映射
    ③ 代理池选闲置(account_count=0 或未被映射引用) → 记入映射后返回
    ④ 池空 → (0,"") 调用方裸推
    本地映射只作「我发出去过哪些代理」的分配记录 —— 定制部署的 scope key
    没有 accounts 读权限, sub2api 占用计数读不到, 这是唯一可行的真相源。"""
    email = (email or "").strip().lower()
    rec = db.proxy_binding_get(email)
    if rec and int(rec.get("proxy_id") or 0):
        return int(rec["proxy_id"]), f"ledger#{rec['proxy_id']}"
    aid = find_account_id(email)
    if aid:
        try:
            resp = _session().get(f"{_base()}/api/v1/admin/accounts/{int(aid)}",
                                  headers=_headers(), timeout=15)
            if resp.status_code == 200:
                body = resp.json() or {}
                data = body.get("data") if isinstance(body.get("data"), dict) else body
                cur = int(data.get("proxy_id") or 0)
                if cur:
                    db.proxy_binding_upsert(email, f"pool#{cur}", cur, "")
                    return cur, f"already#{cur}"
        except Exception:  # noqa: BLE001
            pass
    for px in list_proxies():
        pxid = int(px.get("id") or 0)
        if not pxid:
            continue
        if (px.get("status") or "active") != "active":
            continue
        ac = px.get("account_count")
        if ac is not None and int(ac) != 0:
            continue  # 占用数可读时严格只拿真闲置
        if db.proxy_binding_sid_used(f"pool#{pxid}"):
            continue  # 本台已发出过这个代理, 不重复分配
        db.proxy_binding_upsert(email, f"pool#{pxid}", pxid, px.get("name") or "")
        return pxid, px.get("name") or f"pool#{pxid}"
    return 0, ""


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
    # 一一对应代理绑定：导入时随 body 下发 proxy_id（定制 scope key 无 accounts
    # 读写权限, 这是唯一绑定路径; 全权限 key 下再走 PUT 兜底双保险）
    pid, pdesc = 0, ""
    if proxybind_enabled():
        try:
            pid, pdesc = ensure_proxy_binding(email)
        except Exception as e:  # noqa: BLE001
            pid = 0
            for cfg in db.team_list_configs():
                if db.team_find_seat(int(cfg["id"]), email):
                    db.team_log(int(cfg["id"]), "proxy_bind_fail", email, str(e)[:120])
                    break
    _mn = _mother_for_email(email)
    _disp = ("%s|%s" % (email, _mn)) if _mn and _mn != email else email
    res = import_sessions([_export_for_account(acc)], gids, proxy_id=pid or None, name=_disp)
    # 双保险：导入后显式恢复调度开关 —— sub2api 的 error 翻转/某些更新路径会连坐
    # schedulable=false 且不回弹。import 响应 items 自带 account_id,
    # 直接 POST /schedulable —— scope key 无 accounts 读权限也能走通
    # 无条件兜底启用 —— 不依赖 items 是否带回 account_id, 也覆盖
    # status=active 但 schedulable=false 的漏网情形
    if res.get("created") or res.get("updated") or res.get("items"):
        try:
            ensure_account_enabled(email)
        except Exception:  # noqa: BLE001
            pass
        for item in (res.get("items") or []):
            iid = item.get("account_id")
            if iid:
                clear_temp_unschedulable(iid)
                set_schedulable(iid)
                break
        if pid:
            try:
                aid = find_account_id(email)  # key 无读权限时返回 None, 静默跳过
                if aid:
                    bind_account_proxy(aid, pid)
            except Exception:  # noqa: BLE001
                pass
            for cfg in db.team_list_configs():
                if db.team_find_seat(int(cfg["id"]), email):
                    db.team_log(int(cfg["id"]), "proxy_bind", email, f"绑定代理#{pid} ({pdesc})")
                    break
    for cfg in db.team_list_configs():
        if set(cfg_group_ids(cfg)) & set(gids) and db.team_find_seat(int(cfg["id"]), email):
            db.team_log(int(cfg["id"]), "sub2api_push", email,
                        f"已推送分组#{','.join(map(str, gids))} "
                        f"(created={res['created']} updated={res['updated']} failed={res['failed']})"
                        + (f" · {reason}" if reason else ""))
    return res
