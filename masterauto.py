"""母号自动化：凭证自动登录 → 建/更新 Team 配置 → 名称带订阅到期时间 → AT 过期自动重登。

设计：
  - 母号凭证存 accounts 表，kind='master'（不进入子号推送/席位流程）
  - 登录成功后 post_login_setup()：查订阅到期 → 建/更新 team_config（owner_account_id 关联）
  - watchdog_scan() 周期扫描：AT 快过期先 refresh_token 续，续不动就全量重登；
    顺带刷新配置名称里的到期时间
"""
from __future__ import annotations

import datetime
import re
import time
from typing import Any, Optional

import db


def _fmt_expiry(iso: str) -> str:
    """ISO/常见时间串 → 'YYYY/M/D HH:MM:SS'（本地时区）。无法解析返回 ''。"""
    iso = (iso or "").strip()
    if not iso:
        return ""
    try:
        s = iso.replace("Z", "+00:00")
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return f"{dt.year}/{dt.month}/{dt.day} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
    except Exception:  # noqa: BLE001
        m = re.search(r"(20\d{2})[-/](\d{1,2})[-/](\d{1,2})[T ](\d{1,2}):(\d{2})(?::(\d{2}))?", iso)
        if m:
            y, mo, d, h, mi, se = m.groups()
            return f"{int(y)}/{int(mo)}/{int(d)} {int(h):02d}:{mi}:{se or '00'}"
    return ""


def _strip_expiry_from_name(name: str) -> str:
    """去掉名称末尾的到期时间串，得到基础名（邮箱）。"""
    return re.sub(r"\s+20\d{2}/\d{1,2}/\d{1,2}(\s+\d{1,2}:\d{2}(:\d{2})?)?\s*$", "", (name or "").strip())


def query_expiry(token: str, workspace_id: str, proxy_url: Optional[str] = None) -> str:
    """用母号 AT 查订阅 active_until，返回格式化到期串（失败 ''）。"""
    import team as team_mod
    try:
        api = team_mod.TeamAPI(token, workspace_id, proxy=proxy_url)
        try:
            sub = api.subscription()
        finally:
            try:
                api.session.close()
            except Exception:  # noqa: BLE001
                pass
        ent = sub.get("entitlement") or {}
        iso = sub.get("active_until") or ent.get("expires_at") or ""
        return _fmt_expiry(str(iso))
    except Exception:  # noqa: BLE001
        return ""


def _name_with_expiry(email: str, expiry: str) -> str:
    return f"{email} {expiry}".strip() if expiry else email


def post_login_setup(acc: dict[str, Any], log=lambda m: None) -> Optional[int]:
    """母号登录成功后：查到期 → 创建/更新 team_config。返回 config_id。"""
    email = acc.get("email") or ""
    at = acc.get("access_token") or ""
    ws = acc.get("chatgpt_account_id") or ""
    if not at or not ws:
        log(f"母号 {email} 缺 token/workspace，跳过建配置")
        return None

    # 代理 lease 与 build_api 同策略
    from proxy_chain import ProxyLease, resolve_account_spec
    try:
        spec, _ = resolve_account_spec((acc.get("proxy") or "").strip(), f"master-{email}", db.default_proxy())
    except RuntimeError:
        spec = ""
    expiry = ""
    try:
        if spec:
            with ProxyLease(spec, rotate_sid=False, strict=False) as proxy_url:
                expiry = query_expiry(at, ws, proxy_url=proxy_url)
        else:
            expiry = query_expiry(at, ws)
    except Exception:  # noqa: BLE001
        pass

    # 已有 owner 配置 → 只更新名称/workspace；没有 → 新建
    existing = None
    for cfg in db.team_list_configs():
        if int(cfg.get("owner_account_id") or 0) == int(acc["id"]):
            existing = cfg
            break
    if existing:
        base = _strip_expiry_from_name(existing.get("name") or "") or email
        db.team_update_config(int(existing["id"]), name=_name_with_expiry(base, expiry), workspace_id=ws)
        log(f"母号配置已更新: cfg{existing['id']} 到期 {expiry or '未知'}")
        return int(existing["id"])

    payload = {
        "name": _name_with_expiry(email, expiry),
        "owner_account_id": int(acc["id"]),
        "workspace_id": ws,
        "enabled": 1,
    }
    payload = db.team_inherit_defaults(payload)  # 模板优先(分组/开关/席位参数)
    # 无模板时的兜底默认
    for k, v in (("role", "standard-user"), ("seat_type", "prolite"), ("seat_ttl_seconds", 86400),
                 ("auto_refill", 1), ("seat_limit", 8), ("ttl_from_accept", 1),
                 ("auto_push", 0), ("auto_pipeline", 0)):
        if payload.get(k) in (None, ""):
            payload[k] = v
    cid = db.team_add_config(payload)
    log(f"母号配置已创建: cfg{cid} {email} 到期 {expiry or '未知'}(已继承模板分组/开关)")
    return cid


def refresh_name_expiry(cfg: dict[str, Any], acc: dict[str, Any]) -> None:
    """刷新配置名称里的到期时间（续费后会变化）。"""
    at = acc.get("access_token") or ""
    ws = (cfg.get("workspace_id") or acc.get("chatgpt_account_id") or "").strip()
    if not at or not ws:
        return
    expiry = query_expiry(at, ws)
    if not expiry:
        return
    base = _strip_expiry_from_name(cfg.get("name") or "") or (acc.get("email") or "")
    new_name = _name_with_expiry(base, expiry)
    if new_name != (cfg.get("name") or ""):
        db.team_update_config(int(cfg["id"]), name=new_name)


def watchdog_scan(manager=None, log=lambda m: None) -> dict[str, int]:
    """扫一轮全部 owner 关联配置：AT 快过期→refresh→失败则重登；顺带刷新到期名。
    返回统计。"""
    import team as team_mod
    stats = {"scanned": 0, "refreshed": 0, "relogin": 0, "renamed": 0, "failed": 0}
    for cfg in db.team_list_configs():
        owner_id = int(cfg.get("owner_account_id") or 0)
        if not owner_id or not int(cfg.get("enabled") or 0):
            continue
        acc = db.get_account(owner_id)
        if not acc or not acc.get("password"):
            continue
        stats["scanned"] += 1
        exp = int(acc.get("expires_at") or 0)
        need = exp < time.time() + 1800 or not acc.get("access_token")
        if need:
            ok = False
            if acc.get("refresh_token"):
                try:
                    team_mod._refresh_account_token(acc)
                    ok = True
                    stats["refreshed"] += 1
                    log(f"cfg{cfg['id']} {acc['email']}: AT 已用 refresh_token 续期")
                except Exception as exc:  # noqa: BLE001
                    log(f"cfg{cfg['id']} {acc['email']}: refresh 失败({str(exc)[:60]})→全量重登")
            if not ok and manager is not None:
                try:
                    manager.submit(int(acc["id"]))
                    stats["relogin"] += 1
                    log(f"cfg{cfg['id']} {acc['email']}: 已提交重新登录")
                except Exception as exc:  # noqa: BLE001
                    stats["failed"] += 1
                    log(f"cfg{cfg['id']} {acc['email']}: 重登提交失败 {str(exc)[:60]}")
        else:
            try:
                before = cfg.get("name") or ""
                refresh_name_expiry(cfg, acc)
                after_cfg = db.team_get_config(int(cfg["id"]))
                if after_cfg and (after_cfg.get("name") or "") != before:
                    stats["renamed"] += 1
            except Exception:  # noqa: BLE001
                pass
    return stats
