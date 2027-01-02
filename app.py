"""Codex 协议授权 Web 控制台 —— Flask 入口。

启动: python app.py [--host 0.0.0.0] [--port 8787]
"""
from __future__ import annotations

import argparse
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request, send_file, send_from_directory

import db
from codex_client import AuthError, CodexAuthClient, refresh_tokens
from manager import JobManager, totp_now
from proxy_chain import ProxyLease, clear_detect_cache, detect_local_proxies, get_local_proxy, parse_proxy, resolve_account_spec
import team as team_mod

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = Flask(__name__, static_folder=str(STATIC_DIR), static_url_path="/static")
app.json.ensure_ascii = False
manager = JobManager(max_workers=8)


def err(status: int, message: str):
    return jsonify({"detail": message}), status


def _public_account(a: dict[str, Any]) -> dict[str, Any]:
    d = dict(a)
    d["has_password"] = bool(a.get("password"))
    d["has_totp"] = bool(a.get("totp_secret"))
    d["token_expired"] = bool(a.get("expires_at") and a["expires_at"] < time.time())
    return d


def _export_for(acc: dict[str, Any]) -> dict[str, Any]:
    return {
        "email": acc.get("email", ""),
        "name": acc.get("email_name", ""),
        "platform": "openai",
        "chatgpt_account_id": acc.get("chatgpt_account_id", ""),
        "chatgpt_user_id": acc.get("chatgpt_user_id", ""),
        "user_id": acc.get("chatgpt_user_id", ""),
        "plan_type": acc.get("plan_type", ""),
        "organization_id": acc.get("organization_id", ""),
        "access_token": acc.get("access_token", ""),
        "refresh_token": acc.get("refresh_token", ""),
        "id_token": acc.get("id_token", ""),
        "exp": acc.get("expires_at", 0),
    }


# ------------------------------ pages -------------------------------------
@app.get("/")
def index():
    resp = send_from_directory(str(STATIC_DIR), "index.html")
    resp.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return resp


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "time": int(time.time())})


# ------------------------------ accounts ----------------------------------
def _owner_email_from_token(tok: str) -> str:
    """从配置里的母号 token (JWT) profile claim 抠邮箱, 免关联账号库。"""
    try:
        import base64 as _b64
        payload = tok.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        d = json.loads(_b64.urlsafe_b64decode(payload))
        return (d.get("https://api.openai.com/profile", {}) or {}).get("email") or ""
    except Exception:  # noqa: BLE001
        return ""


@app.get("/api/accounts")
def api_list_accounts():
    accs = db.list_accounts()
    seat_map = db.team_seat_config_map()
    owners = {a.get("id"): a.get("email") or "" for a in accs}
    cfg_tokens = {c.get("id"): c.get("token_override") or "" for c in db.team_list_configs()}
    out = []
    for a in accs:
        d = _public_account(a)
        m = seat_map.get((a.get("email") or "").lower())
        if m:
            d["team_config_name"] = m.get("config_name") or ""
            owner = owners.get(m.get("owner_account_id"), "")
            if not owner:
                owner = _owner_email_from_token(cfg_tokens.get(m.get("config_id"), ""))
            d["team_owner_email"] = owner
        out.append(d)
    return jsonify(out)


@app.post("/api/accounts")
def api_add_account():
    body = request.get_json(silent=True) or {}
    email = (body.get("email") or "").strip()
    if not email:
        return err(400, "email 不能为空")
    if db.find_account_by_email(email):
        return err(409, "该邮箱已存在")
    totp = (body.get("totp_secret") or "").strip()
    if totp:
        try:
            totp_now(totp)
        except AuthError as exc:
            return err(400, f"2FA secret 无效: {exc}")
    aid = db.add_account({
        "email": email, "password": body.get("password") or "", "totp_secret": totp,
        "proxy": (body.get("proxy") or "auto"), "rotate_sid": 1 if body.get("rotate_sid") else 0,
        "prefer_workspace": body.get("prefer_workspace") or "auto",
    })
    return jsonify({"id": aid})


@app.patch("/api/accounts/<int:account_id>")
def api_patch_account(account_id: int):
    acc = db.get_account(account_id)
    if not acc:
        return err(404, "账号不存在")
    body = request.get_json(silent=True) or {}
    fields = {}
    for k in ("password", "totp_secret", "proxy", "prefer_workspace"):
        if body.get(k) is not None:
            fields[k] = (body[k] or "").strip() if k != "password" else body[k]
    if body.get("rotate_sid") is not None:
        fields["rotate_sid"] = 1 if body["rotate_sid"] else 0
    if fields.get("totp_secret"):
        try:
            totp_now(fields["totp_secret"])
        except AuthError as exc:
            return err(400, f"2FA secret 无效: {exc}")
    db.update_account(account_id, **fields)
    return jsonify({"ok": True})


@app.delete("/api/accounts/<int:account_id>")
def api_delete_account(account_id: int):
    if not db.get_account(account_id):
        return err(404, "账号不存在")
    db.delete_account(account_id)
    return jsonify({"ok": True})


@app.get("/api/accounts/<int:account_id>/tokens")
def api_account_tokens(account_id: int):
    acc = db.get_account(account_id)
    if not acc:
        return err(404, "账号不存在")
    return jsonify({
        "id": acc["id"], "email": acc["email"],
        "access_token": acc.get("access_token", ""),
        "refresh_token": acc.get("refresh_token", ""),
        "id_token": acc.get("id_token", ""),
        "expires_at": acc.get("expires_at", 0),
        "plan_type": acc.get("plan_type", ""),
        "chatgpt_account_id": acc.get("chatgpt_account_id", ""),
        "export": _export_for(acc),
    })


# ------------------------------- jobs -------------------------------------
@app.post("/api/accounts/<int:account_id>/authorize")
def api_authorize(account_id: int):
    acc = db.get_account(account_id)
    if not acc:
        return err(404, "账号不存在")
    if not acc.get("password"):
        return err(400, "未设置密码")
    job_id = manager.submit(account_id)
    return jsonify({"job_id": job_id})


@app.post("/api/authorize/batch")
def api_authorize_batch():
    body = request.get_json(silent=True) or {}
    ids = [int(i) for i in (body.get("ids") or []) if db.get_account(int(i))]
    if not ids:
        return err(400, "没有有效账号")
    jobs = [{"id": j, "account_id": a} for j, a in zip(manager.submit_many(ids), ids)]
    return jsonify({"jobs": jobs})


@app.get("/api/jobs")
def api_list_jobs():
    limit = max(1, min(500, int(request.args.get("limit", 100))))
    jobs = db.list_jobs(limit)
    for j in jobs:
        j.pop("tokens_json", None)
    return jsonify(jobs)


@app.get("/api/jobs/<int:job_id>")
def api_job(job_id: int):
    j = db.get_job(job_id)
    if not j:
        return err(404, "任务不存在")
    live = manager.get_live_logs(job_id)
    if live:
        j["logs"] = live
    return jsonify(j)


# ── 子号保险库: 查询/2FA/接码/导入 ─────────────────────────────
def _vault_upsert(email: str, password: str = "", totp: str = "", mail_url: str = "",
                  tokens: dict[str, Any] | None = None, kind: str = "") -> None:
    """凭证沉淀: 任何流经系统的子号都进库, 已存在则补齐空字段。"""
    email = (email or "").strip().lower()
    if not email:
        return
    acc = db.find_account_by_email(email)
    kw: dict[str, Any] = {}
    if tokens:
        kw.update(tokens)
    if acc:
        if password and not acc.get("password"):
            kw["password"] = password
        if totp and not acc.get("totp_secret"):
            kw["totp_secret"] = totp
        if mail_url and not acc.get("mail_pickup_url"):
            kw["mail_pickup_url"] = mail_url
        if kw:
            db.update_account(int(acc["id"]), **kw)
    else:
        db.add_account({
            "email": email, "password": password, "totp_secret": totp,
            "proxy": "auto", "rotate_sid": 0, "prefer_workspace": "auto",
            "kind": kind or "child", "mail_pickup_url": mail_url,
        })


@app.get("/api/vault/list")
def api_vault_list():
    q = (request.args.get("q") or "").strip().lower()
    out = []
    for a in db.list_accounts():
        em = (a.get("email") or "").strip().lower()
        if q and q not in em:
            continue
        out.append({
            "id": a["id"], "email": em, "kind": a.get("kind") or "",
            "plan_type": a.get("plan_type") or "", "status": a.get("status") or "",
            "has_password": bool(a.get("password")), "has_totp": bool(a.get("totp_secret")),
            "has_mail": bool(a.get("mail_pickup_url") or (a.get("mail_client_id") and a.get("mail_refresh_token"))),
            "updated_at": int(a.get("updated_at") or 0),
        })
    out.sort(key=lambda x: x["updated_at"], reverse=True)
    return jsonify({"total": len(out), "items": out[:500]})


@app.get("/api/vault/lookup")
def api_vault_lookup():
    email = (request.args.get("email") or "").strip().lower()
    acc = db.find_account_by_email(email)
    if not acc:
        return jsonify({"found": False})
    return jsonify({
        "found": True, "id": acc["id"], "email": email,
        "password": acc.get("password") or "",
        "totp_secret": acc.get("totp_secret") or "",
        "mail_pickup_url": acc.get("mail_pickup_url") or "",
        "has_imap_mail": bool(acc.get("mail_client_id") and acc.get("mail_refresh_token")),
        "kind": acc.get("kind") or "", "plan_type": acc.get("plan_type") or "",
        "status": acc.get("status") or "", "updated_at": int(acc.get("updated_at") or 0),
    })


@app.get("/api/vault/totp")
def api_vault_totp():
    email = (request.args.get("email") or "").strip().lower()
    acc = db.find_account_by_email(email)
    if not acc or not acc.get("totp_secret"):
        return jsonify({"ok": False, "error": "无2FA密钥"})
    try:
        code = totp_now(acc["totp_secret"].replace(" ", ""))
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(exc)[:80]})
    return jsonify({"ok": True, "code": code, "remaining": 30 - int(time.time()) % 30})


@app.post("/api/vault/mailcode")
def api_vault_mailcode():
    b = request.get_json(silent=True) or {}
    email = (b.get("email") or "").strip().lower()
    acc = db.find_account_by_email(email)
    if not acc:
        return jsonify({"ok": False, "error": "账号不在库"}), 404
    import mail_provider
    try:
        code = mail_provider.wait_for_code_smart(dict(acc), timeout=90.0)
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "error": str(exc)[:150]})
    if not code:
        return jsonify({"ok": False, "error": "90秒内未取到验证码"})
    return jsonify({"ok": True, "code": code})


@app.post("/api/vault/import")
def api_vault_import():
    """纯入库不登录: 粘贴凭证行批量沉淀。"""
    b = request.get_json(silent=True) or {}
    added = updated = skipped = 0
    bad = []
    for raw in (b.get("lines") or "").splitlines():
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        cred = team_mod.parse_cred_line(raw)
        if not cred or not cred.get("password"):
            bad.append(raw[:50])
            skipped += 1
            continue
        email = cred["email"].strip().lower()
        existed = db.find_account_by_email(email)
        _vault_upsert(email, cred["password"], (cred.get("totp") or "").replace(" ", ""),
                      cred.get("mail_url") or "", kind="child")
        if existed:
            updated += 1
        else:
            added += 1
    return jsonify({"added": added, "updated": updated, "skipped": skipped, "bad": bad[:10]})


# ── 批量授权入池: 贴凭证 → 逐个登录 → session JSON 推 sub2api ──
_LI_TASKS: dict[int, dict[str, Any]] = {}
_LI_SEQ = [0]


def _li_worker(task: dict[str, Any], creds: list[dict], group_ids: list[int], proxy_spec: str) -> None:
    import mail_provider
    import sub2api
    exports: list[dict[str, Any]] = []
    for cred in creds:
        email = cred["email"]
        item = {"email": email, "ok": False, "error": ""}
        task["items"].append(item)
        try:
            spec, _ = resolve_account_spec(proxy_spec, email, db.default_proxy())
            with ProxyLease(spec, rotate_sid=True, strict=True) as proxy_url:
                client = CodexAuthClient(proxy=proxy_url)
                acc_stub = {"email": email, "mail_pickup_url": cred.get("mail_url") or ""}
                res = client.login(
                    email, cred["password"],
                    lambda c=cred: totp_now((c.get("totp") or "").replace(" ", "")),
                    email_code_provider=lambda s=acc_stub: mail_provider.wait_for_code_smart(s))
            u = res.user
            now = int(time.time())
            _vault_upsert(email, cred["password"], (cred.get("totp") or "").replace(" ", ""),
                          cred.get("mail_url") or "", kind="child")
            exports.append(sub2api._export_for_account({
                "email": email, "access_token": res.access_token,
                "refresh_token": res.refresh_token, "id_token": res.id_token,
                "expires_at": int(u.get("exp") or (now + res.expires_in)),
                "chatgpt_account_id": u.get("chatgpt_account_id", ""),
                "chatgpt_user_id": u.get("chatgpt_user_id", ""),
                "organization_id": u.get("organization_id", ""),
                "plan_type": u.get("plan_type", ""),
            }))
            item["ok"], item["plan"] = True, u.get("plan_type", "")
            task["ok"] += 1
        except Exception as exc:  # noqa: BLE001
            item["error"] = str(exc)[:160]
            task["fail"] += 1
        task["done"] += 1
        time.sleep(2)
    if exports:
        try:
            # 逐账号导入, name=email —— 批量统一命名会让池里按邮箱搜不到, 且 update 不改名
            merged = {"total": 0, "created": 0, "updated": 0, "failed": 0, "items": [], "errors": []}
            for ex in exports:
                em = (ex.get("email") or "").strip().lower()
                try:
                    r1 = sub2api.import_sessions([ex], group_ids, update_existing=True, name=em or "批量授权入池")
                    for k in ("total", "created", "updated", "failed"):
                        merged[k] += int(r1.get(k) or 0)
                    merged["items"].extend(r1.get("items") or [])
                    merged["errors"].extend(r1.get("errors") or [])
                except Exception as exc:  # noqa: BLE001
                    merged["failed"] += 1
                    merged["errors"].append({"email": em, "error": str(exc)[:120]})
            task["pushed"] = merged
            # 逐个兜底启用: 优先用 import 响应里的 account_id, 其次按邮箱找
            enabled = 0
            ok_emails = {i["email"] for i in task["items"] if i.get("ok")}
            for it in (task["pushed"].get("items") or []):
                iid = it.get("account_id")
                if not iid:
                    continue
                try:
                    if sub2api.ensure_enabled_by_id(iid):
                        enabled += 1
                except Exception:  # noqa: BLE001
                    pass
            if not enabled:  # items 没带id时按邮箱兜底
                for em in ok_emails:
                    try:
                        if sub2api.ensure_account_enabled(em):
                            enabled += 1
                    except Exception:  # noqa: BLE001
                        pass
            task["enabled"] = enabled
        except Exception as exc:  # noqa: BLE001
            task["pushed"] = {"error": str(exc)[:200]}
    task["state"] = "done"


@app.post("/api/login-import")
def api_login_import():
    b = request.get_json(silent=True) or {}
    group_ids = [int(g) for g in (b.get("group_ids") or [])]
    creds, bad = [], []
    for raw in (b.get("lines") or "").splitlines():
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        cred = team_mod.parse_cred_line(raw)
        if not cred or not cred.get("password") or not cred.get("totp"):
            bad.append(raw[:60])
            continue
        creds.append(cred)
    if not creds:
        return err(400, "没有可解析的凭证 (email----密码----2FA)")
    _LI_SEQ[0] += 1
    tid = _LI_SEQ[0]
    _LI_TASKS[tid] = {"id": tid, "state": "running", "total": len(creds), "done": 0,
                      "ok": 0, "fail": 0, "items": [], "bad": bad, "pushed": None,
                      "started_at": int(time.time())}
    threading.Thread(target=_li_worker, args=(_LI_TASKS[tid], creds, group_ids, b.get("proxy") or ""), daemon=True).start()
    return jsonify({"task_id": tid, "total": len(creds), "bad": bad})


@app.get("/api/login-import/<int:tid>")
def api_login_import_status(tid: int):
    t = _LI_TASKS.get(tid)
    if not t:
        return err(404, "任务不存在")
    return jsonify(t)


# --------------------------- one-shot login -------------------------------
@app.post("/api/login")
def api_login():
    body = request.get_json(silent=True) or {}
    try:
        spec, _ = resolve_account_spec(body.get("proxy") or "", body.get("email") or "login", db.default_proxy())
    except RuntimeError as exc:
        return jsonify({"ok": False, "error": {"step": "proxy", "message": str(exc)}, "logs": []}), 400
    rotate = bool(body.get("rotate_sid"))
    logs: list[str] = []
    prefer = (body.get("prefer_workspace") or "").strip()
    workspace_id = prefer if prefer and prefer not in ("auto", "personal", "organization", "team") else None
    prefer_kind = "organization" if prefer == "team" else (prefer if prefer in ("personal", "organization") else "")
    try:
        with ProxyLease(spec, rotate_sid=rotate, strict=True) as proxy_url:
            client = CodexAuthClient(proxy=proxy_url, log=logs.append)
            import mail_provider
            res = client.login(body.get("email", "").strip(), body.get("password", ""),
                               lambda: totp_now(body.get("totp_secret", "")),
                               workspace_id=workspace_id, prefer_kind=prefer_kind,
                               email_code_provider=lambda: mail_provider.wait_for_code(
                                   body.get("email", "").strip(), log=logs.append))
            egress_ip = client.egress_ip
    except AuthError as exc:
        return jsonify({"ok": False, "error": exc.to_dict(), "logs": logs}), 400
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "error": {"step": "proxy", "message": str(exc)}, "logs": logs}), 400
    u0 = res.user
    em0 = (body.get("email") or "").strip().lower()
    now0 = int(time.time())
    tok = {"access_token": res.access_token, "refresh_token": res.refresh_token,
           "id_token": res.id_token, "expires_at": int(u0.get("exp") or (now0 + res.expires_in)),
           "chatgpt_account_id": u0.get("chatgpt_account_id", ""),
           "chatgpt_user_id": u0.get("chatgpt_user_id", ""),
           "organization_id": u0.get("organization_id", ""),
           "plan_type": u0.get("plan_type", ""), "status": "success", "error": ""}
    try:
        _vault_upsert(em0, body.get("password", ""),
                      (body.get("totp_secret") or "").replace(" ", ""), tokens=tok, kind="child")
    except Exception:  # noqa: BLE001
        pass
    push_res = None
    if body.get("push"):
        try:
            import sub2api
            acc_db = db.find_account_by_email(em0)
            if acc_db:
                gids_in = []
                for x in (body.get("group_ids") or []):
                    try:
                        gids_in.append(int(x))
                    except (TypeError, ValueError):
                        pass
                if gids_in:
                    push_res = sub2api.import_sessions([sub2api._export_for_account(acc_db)], gids_in,
                                                       update_existing=True, name=em0 or "手动复活")
                else:
                    push_res = sub2api.push_account(em0, reason="手动快速复活")
                if not push_res:
                    # 无席位分组映射(如已被踢) → 直接import, update_existing 照样复活池内账号
                    push_res = sub2api.import_sessions([sub2api._export_for_account(acc_db)], [],
                                                       update_existing=True, name=em0 or "手动复活")
                try:
                    ids = [it.get("account_id") for it in (push_res.get("items") or []) if it.get("account_id")]
                    if ids:
                        push_res["enabled"] = all(sub2api.ensure_enabled_by_id(i) for i in ids[:1])
                    else:
                        push_res["enabled"] = bool(sub2api.ensure_account_enabled(em0))
                except Exception:  # noqa: BLE001
                    pass
        except Exception as exc:  # noqa: BLE001
            push_res = {"error": str(exc)[:150]}
    return jsonify({"ok": True, "tokens": res.raw, "export": res.to_export(), "user": res.user,
                    "logs": logs, "egress_ip": egress_ip, "push": push_res})


@app.post("/api/refresh")
def api_refresh():
    body = request.get_json(silent=True) or {}
    try:
        spec, _ = resolve_account_spec(body.get("proxy") or "", "refresh", db.default_proxy())
    except RuntimeError as exc:
        return err(400, str(exc))
    try:
        with ProxyLease(spec, rotate_sid=False, strict=True) as proxy_url:
            data = refresh_tokens((body.get("refresh_token") or "").strip(), proxy=proxy_url)
    except AuthError as exc:
        return err(400, str(exc))
    except Exception as exc:  # noqa: BLE001
        return err(400, str(exc))
    return jsonify({"ok": True, "tokens": data})


# ------------------------------ proxy -------------------------------------
@app.get("/api/settings")
def api_settings_get():
    return jsonify({
        "default_proxy": db.default_proxy(),
        "sub2api_url": db.get_setting("sub2api_url", ""),
        "sub2api_key_set": bool(db.get_setting("sub2api_key", "")),
        "s2pool_watch": db.get_setting("s2pool_watch", "0") == "1",
        "s2pool_interval": db.get_setting("s2pool_interval", "5"),
        "proxybind_enabled": db.get_setting("proxybind_enabled", "0") == "1",
        "proxybind_template": db.get_setting("proxybind_template", ""),
        "proxybind_count": db.proxy_binding_count(),
        "pay_card_set": bool(db.get_setting("pay_card_number", "")),
        "pay_card_last4": (db.get_setting("pay_card_number", "") or "")[-4:],
    })


@app.post("/api/settings")
def api_settings_set():
    body = request.get_json(silent=True) or {}
    if "default_proxy" in body:
        dp = (body.get("default_proxy") or "").strip()
        if ":***" in dp:
            return err(400, "代理密码是掩码 *** —— 拒绝保存（掩码入库会让所有操作鉴权失败）。请重新输入完整密码")
        db.set_setting("default_proxy", dp)
    if "sub2api_url" in body:
        db.set_setting("sub2api_url", (body.get("sub2api_url") or "").strip())
    if "sub2api_key" in body and body.get("sub2api_key"):
        db.set_setting("sub2api_key", (body.get("sub2api_key") or "").strip())
    if "s2pool_watch" in body:
        db.set_setting("s2pool_watch", "1" if body.get("s2pool_watch") else "0")
    if "s2pool_interval" in body:
        try:
            db.set_setting("s2pool_interval", str(max(1, int(body.get("s2pool_interval") or 5))))
        except (TypeError, ValueError):
            pass
    if "proxybind_enabled" in body:
        db.set_setting("proxybind_enabled", "1" if body.get("proxybind_enabled") else "0")
    if "proxybind_template" in body:
        tpl = (body.get("proxybind_template") or "").strip()
        if tpl and "{sid}" not in tpl:
            return err(400, "代理模板必须包含 {sid} 占位符 —— 没有它无法保证一一对应不重复")
        db.set_setting("proxybind_template", tpl)
    if isinstance(body.get("pay_card"), dict):
        for k in ("number", "cvc", "exp_year", "exp_month", "name", "line1", "city", "state", "postal_code", "country"):
            v = str(body["pay_card"].get(k) or "").strip()
            if v:
                db.set_setting(f"pay_card_{k}", v)
    return jsonify({"ok": True, "default_proxy": db.default_proxy(),
                    "sub2api_url": db.get_setting("sub2api_url", ""),
                    "sub2api_key_set": bool(db.get_setting("sub2api_key", ""))})


@app.get("/api/sub2api/groups")
def api_sub2api_groups():
    """从 sub2api 拉分组列表（配了 url+key 才可用）。"""
    import sub2api
    try:
        groups = sub2api.list_groups()
    except sub2api.Sub2APIError as exc:
        return err(400, str(exc))
    return jsonify({"groups": groups})


@app.post("/api/team/<int:cid>/sub2api-push")
def api_team_sub2api_push(cid: int):
    """手动把本车所有已授权成员号推到配置的分组。"""
    import sub2api
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    import sub2api as _s2
    if not _s2.cfg_group_ids(cfg):
        return err(400, "本车未配置 sub2api 分组")
    b = request.get_json(silent=True) or {}
    only = {str(e).strip().lower() for e in (b.get("emails") or []) if str(e).strip()}
    pushed, skipped, failed = 0, 0, []
    for seat in db.team_list_seats(cid):
        if seat["status"] not in ("invited", "active"):
            continue
        if only and seat["email"].strip().lower() not in only:
            continue
        try:
            r = sub2api.push_account(seat["email"], reason="手动批量推送")
            if r:
                pushed += 1
            else:
                skipped += 1
        except sub2api.Sub2APIError as exc:
            failed.append(f"{seat['email']}: {exc}")
    db.team_log(cid, "sub2api_push", "", f"批量推送完成 pushed={pushed} skipped={skipped} failed={len(failed)}")
    return jsonify({"ok": not failed, "pushed": pushed, "skipped": skipped, "failed": failed})


@app.get("/api/proxy/detect")
def api_proxy_detect():
    force = request.args.get("force") in ("1", "true")
    if force:
        clear_detect_cache()
    return jsonify(detect_local_proxies(use_cache=not force))


@app.post("/api/proxy/test")
def api_proxy_test():
    body = request.get_json(silent=True) or {}
    spec = (body.get("proxy") or "auto").strip() or "auto"
    result = manager.test_proxy(spec, rotate_sid=bool(body.get("rotate_sid")))
    return jsonify(result)


@app.post("/api/proxy/parse")
def api_proxy_parse():
    body = request.get_json(silent=True) or {}
    try:
        spec = parse_proxy(body.get("proxy") or "")
    except ValueError as exc:
        return err(400, str(exc))
    if spec is None:
        return jsonify({"kind": "none", "normalized": "auto"})
    return jsonify({
        "kind": spec.scheme, "normalized": spec.url(), "masked": spec.masked(),
        "host": spec.host, "port": spec.port, "has_auth": bool(spec.username),
    })


@app.post("/api/accounts/<int:account_id>/refresh")
def api_account_refresh(account_id: int):
    try:
        data = manager.refresh(account_id)
    except AuthError as exc:
        return err(400, str(exc))
    return jsonify({"ok": True, "tokens": data})


def _sub2api_backup_entry(acc: dict[str, Any], now: int) -> dict[str, Any]:
    """单个账号 → sub2api 整包备份格式的 account 对象（与官方导出逐字段一致）。"""
    import datetime
    em = (acc.get("email") or "").strip().lower()
    exp_at = int(acc.get("expires_at") or 0)
    exp_in = max(0, exp_at - now)
    exp_iso = datetime.datetime.utcfromtimestamp(exp_at).strftime("%Y-%m-%dT%H:%M:%S.000Z") if exp_at else ""
    email_key = em.replace("@", "_").replace(".", "_")
    ws = acc.get("chatgpt_account_id") or ""
    local_iso = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).strftime("%Y-%m-%dT%H:%M:%S+08:00")
    return {
        "name": em, "platform": "openai", "type": "oauth",
        "auto_pause_on_expired": False,
        "concurrency": 10, "priority": 1, "rate_multiplier": 1,
        "credentials": {
            "access_token": acc.get("access_token", ""),
            "refresh_token": acc.get("refresh_token", ""),
            "id_token": acc.get("id_token", ""),
            "chatgpt_account_id": ws,
            "chatgpt_user_id": acc.get("chatgpt_user_id", ""),
            "email": em,
            "expires_at": exp_iso,
            "expires_in": exp_in,
            "organization_id": acc.get("organization_id", ""),
            "plan_type": acc.get("plan_type", ""),
        },
        "extra": {
            "codex_5h_reset_after_seconds": 0, "codex_5h_reset_at": local_iso,
            "codex_5h_used_percent": 0, "codex_5h_window_minutes": 0,
            "codex_7d_reset_after_seconds": 604800, "codex_7d_reset_at": local_iso,
            "codex_7d_used_percent": 0, "codex_7d_window_minutes": 10080,
            "codex_primary_over_secondary_percent": 0,
            "codex_primary_reset_after_seconds": 604800, "codex_primary_used_percent": 0,
            "codex_primary_window_minutes": 10080,
            "codex_secondary_reset_after_seconds": 0, "codex_secondary_used_percent": 0,
            "codex_secondary_window_minutes": 0,
            "codex_usage_updated_at": local_iso,
            "email": em, "email_key": email_key, "name": em,
            "openai_long_context_billing_enabled": False,
            "privacy_mode": "training_off", "source": "cpa-import",
        },
    }


def _sub2api_backup_payload(accounts: list[dict[str, Any]]) -> dict[str, Any]:
    import datetime
    return {
        "exported_at": datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "proxies": [],
        "accounts": accounts,
    }


@app.get("/api/export")
def api_export():
    import datetime
    wanted = {int(x) for x in (request.args.get("ids") or "").split(",") if x.strip().isdigit()}
    now = int(time.time())
    out = []
    for a in db.list_accounts():
        if wanted and a["id"] not in wanted:
            continue
        if not a.get("access_token"):
            continue
        out.append(_sub2api_backup_entry(a, now))
    resp = jsonify(_sub2api_backup_payload(out))
    fname = "sub2api-" + datetime.datetime.now().strftime("%Y%m%d%H%M%S") + ".json"
    resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
    return resp


# ------------------------------ 测活 / 自动修复 ------------------------------
def _health_proxy_lease(acc: dict[str, Any]):
    spec, _ = resolve_account_spec(acc.get("proxy") or "", acc["email"], db.default_proxy())
    return ProxyLease(spec, rotate_sid=False, strict=True)


def _save_health(acc_id: int, res: dict[str, Any]) -> None:
    detail = {
        "plan_type": res.get("plan_type", ""),
        "primary": res.get("primary") or {},
        "secondary": res.get("secondary") or {},
        "limit_reached": res.get("limit_reached", False),
        "error": res.get("error", "")[:200],
    }
    db.update_account(acc_id,
                      health_status="ok" if res.get("ok") else "dead",
                      health_checked_at=int(time.time()),
                      health_detail=json.dumps(detail, ensure_ascii=False))


def health_check_one(acc: dict[str, Any], fix: bool = True) -> dict[str, Any]:
    """测活单个账号。401 时（fix）：先 refresh_token 尝试续期，失败则提交完整重新授权任务。"""
    import health as health_mod
    out: dict[str, Any] = {"id": acc["id"], "email": acc["email"]}
    if not acc.get("access_token"):
        out.update({"ok": False, "state": "no_token", "error": "没有 access_token"})
        return out
    try:
        lease = _health_proxy_lease(acc)
    except RuntimeError as exc:
        out.update({"ok": False, "state": "no_proxy", "error": str(exc)[:200]})
        return out
    with lease as proxy_url:
        try:
            res = health_mod.check_usage(acc["access_token"], acc.get("chatgpt_account_id") or "", proxy=proxy_url)
        except health_mod.HealthError as exc:
            out.update({"ok": False, "state": "network_error", "error": str(exc)[:200]})
            return out
        if res.get("ok"):
            _save_health(acc["id"], res)
            out.update({"ok": True, "state": "alive", "plan_type": res.get("plan_type", ""),
                        "primary": res.get("primary"), "secondary": res.get("secondary"),
                        "limit_reached": res.get("limit_reached", False)})
            return out

        status = int(res.get("status") or 0)
        if status != 401 and status != 403:
            _save_health(acc["id"], res)
            out.update({"ok": False, "state": "error", "http": status, "error": (res.get("error") or "")[:200]})
            return out

        # 401/403 — token 死了。先尝试 refresh
        out["state"] = "dead"
        out["http"] = status
        if not fix:
            _save_health(acc["id"], res)
            out.update({"ok": False, "error": "token 失效（401）"})
            return out
        if acc.get("refresh_token"):
            try:
                data = refresh_tokens(acc["refresh_token"], proxy=proxy_url)
                new_tok = data.get("access_token", "")
                if new_tok:
                    exp = int(time.time()) + int(data.get("expires_in", 0) or 0)
                    db.update_account(acc["id"], access_token=new_tok,
                                      refresh_token=data.get("refresh_token") or acc["refresh_token"],
                                      id_token=data.get("id_token") or acc.get("id_token", ""),
                                      expires_at=exp)
                    res2 = health_mod.check_usage(new_tok, acc.get("chatgpt_account_id") or "", proxy=proxy_url)
                    if res2.get("ok"):
                        _save_health(acc["id"], res2)
                        out.update({"ok": True, "state": "refreshed", "plan_type": res2.get("plan_type", ""),
                                    "primary": res2.get("primary"), "secondary": res2.get("secondary")})
                        try:
                            import sub2api
                            if sub2api.auto_push_allowed(acc["email"]):
                                sub2api.push_account(acc["email"], reason="401 复活重推")
                        except Exception:  # noqa: BLE001
                            pass
                        return out
            except Exception as exc:  # noqa: BLE001
                out["refresh_error"] = str(exc)[:160]

        # refresh 不行 → 完整重新授权（后台任务）
        if acc.get("password") and acc.get("totp_secret"):
            try:
                job_id = manager.submit(acc["id"])
                out.update({"ok": False, "state": "reauth_started", "job_id": job_id,
                            "error": "token 失效，已自动提交重新授权任务"})
            except Exception as exc:  # noqa: BLE001
                out.update({"ok": False, "error": f"token 失效，重新授权提交失败: {exc}"[:200]})
        else:
            _save_health(acc["id"], res)
            out.update({"ok": False, "error": "token 失效（401），且账号缺少密码/2FA 无法自动重授权"})
    return out


@app.post("/api/accounts/<int:aid>/health")
def api_health_one(aid: int):
    acc = db.get_account(aid)
    if not acc:
        return err(404, "账号不存在")
    fix = request.args.get("fix", "1") != "0"
    return jsonify(health_check_one(acc, fix=fix))


@app.post("/api/health")
def api_health_batch():
    data = request.get_json(silent=True) or {}
    ids = data.get("ids") or []
    fix = bool(data.get("fix", True))
    accs = []
    for a in db.list_accounts():
        if ids and a["id"] not in ids:
            continue
        if not a.get("access_token"):
            continue
        accs.append(a)
    from concurrent.futures import ThreadPoolExecutor
    results = []
    with ThreadPoolExecutor(max_workers=4) as ex:
        for r in ex.map(lambda a: health_check_one(a, fix=fix), accs):
            results.append(r)
    alive = sum(1 for r in results if r.get("ok"))
    return jsonify({"total": len(results), "alive": alive, "dead": len(results) - alive, "results": results})


@app.post("/api/team/<int:cid>/pipeline")
def api_team_pipeline(cid: int):
    """手动对指定邮箱执行 登录→接受→团队空间重登 pipeline。"""
    import pipeline as pipe_mod
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    data = request.get_json(silent=True) or {}
    emails = [e.strip().lower() for e in (data.get("emails") or []) if e.strip()]
    if not emails:
        return err(400, "没有邮箱")
    started, skipped = [], []
    for e in emails:
        if pipe_mod.trigger(cfg, e):
            started.append(e)
        else:
            skipped.append(e)
    try:
        team_mod.scheduler.wake(cid)
    except Exception:
        pass
    return jsonify({"ok": True, "started": started, "already_running": skipped})


# ------------------------------ team console ------------------------------
def _team_cfg_public(c: dict[str, Any]) -> dict[str, Any]:
    d = dict(c)
    owner = db.get_account(int(c.get("owner_account_id") or 0)) if c.get("owner_account_id") else None
    d["owner_email"] = (owner or {}).get("email", "")
    d["workspace_id"] = c.get("workspace_id") or ((owner or {}).get("chatgpt_account_id", "") or "")
    d.pop("token_override", None)
    d.pop("cookie", None)
    d["has_token_override"] = bool(c.get("token_override"))
    d["has_cookie"] = bool(c.get("cookie"))
    info = team_mod.token_info(c["token_override"]) if c.get("token_override") else {}
    d["master_email"] = info.get("email", "")
    d["master_plan"] = info.get("plan_type", "")
    d["master_exp"] = info.get("exp", 0)
    return d


@app.get("/api/team/configs")
def api_team_configs():
    return jsonify([_team_cfg_public(c) for c in db.team_list_configs()])


@app.post("/api/team/configs")
def api_team_add_config():
    b = request.get_json(silent=True) or {}
    owner_id = int(b.get("owner_account_id") or 0)
    if owner_id and not db.get_account(owner_id):
        return err(400, "团队管理账号不存在")
    if not owner_id and not (b.get("token_override") or "").strip():
        return err(400, "需要选择团队管理账号，或填手动 access_token")
    cid = db.team_add_config(db.team_inherit_defaults(b))
    return jsonify({"id": cid})


@app.patch("/api/team/configs/<int:cid>")
def api_team_patch_config(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    b = request.get_json(silent=True) or {}
    fields: dict[str, Any] = {}
    for k in ("name", "workspace_id", "role", "seat_type", "token_override", "proxy", "sub2api_group_name"):
        if b.get(k) is not None:
            fields[k] = (b[k] or "").strip()
    for k in ("owner_account_id", "seat_ttl_seconds", "seat_limit", "sub2api_group_id"):
        if b.get(k) is not None:
            fields[k] = int(b[k] or 0)
    for k in ("auto_refill", "ttl_from_accept", "enabled", "auto_pipeline", "auto_push"):
        if b.get(k) is not None:
            fields[k] = 1 if b[k] else 0
    if b.get("sub2api_group_ids") is not None:
        fields["sub2api_group_ids"] = db.norm_group_ids(b.get("sub2api_group_ids"))
    db.team_update_config(cid, **fields)
    return jsonify({"ok": True})


@app.delete("/api/team/configs/<int:cid>")
def api_team_delete_config(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    db.team_delete_config(cid)
    return jsonify({"ok": True})


def _import_expiry(token: str, workspace_id: str) -> str:
    """导入母号时查订阅到期时间, 尽力而为不阻塞。"""
    import masterauto
    try:
        spec, _ = resolve_account_spec("", "master-import", db.default_proxy())
    except RuntimeError:
        spec = ""
    try:
        if spec:
            with ProxyLease(spec, rotate_sid=False, strict=False) as proxy_url:
                return masterauto.query_expiry(token, workspace_id, proxy_url=proxy_url)
        return masterauto.query_expiry(token, workspace_id)
    except Exception:  # noqa: BLE001
        return ""


def _name_with_import_expiry(base: str, token: str, workspace_id: str) -> str:
    import masterauto
    base2 = masterauto._strip_expiry_from_name(base)
    expiry = _import_expiry(token, workspace_id)
    return masterauto._name_with_expiry(base2, expiry)


@app.post("/api/team/import")
def api_team_import():
    """导入母号：chatgpt.com Cookie 或 access_token → 创建/更新 Team 配置。"""
    b = request.get_json(silent=True) or {}
    cookie = b.get("cookie") or ""
    token = b.get("access_token") or ""
    if not cookie and not token:
        return err(400, "请填写 cookie 或 access_token")
    try:
        fields = team_mod.import_master_session(
            cookie=cookie, access_token=token, workspace_id=(b.get("workspace_id") or "").strip(),
            name=(b.get("name") or "").strip())
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    if b.get("preview"):
        return jsonify({"preview": True, "email": fields["email"], "plan_type": fields["plan_type"],
                        "workspace_id": fields["workspace_id"]})
    payload = {
        "name": _name_with_import_expiry(fields["name"], fields["token_override"], fields["workspace_id"]),
        "owner_account_id": 0,
        "token_override": fields["token_override"], "token_exp": fields["token_exp"],
        "cookie": fields["cookie"], "workspace_id": fields["workspace_id"],
        "role": (b.get("role") or "standard-user"), "seat_type": (b.get("seat_type") or "prolite"),
        "seat_ttl_seconds": int(b.get("seat_ttl_seconds") or 259200),
        "auto_refill": b.get("auto_refill", True), "seat_limit": int(b.get("seat_limit") or 1),
        "ttl_from_accept": b.get("ttl_from_accept", True), "enabled": True,
    }
    cid = b.get("config_id")
    if cid and db.team_get_config(int(cid)):
        db.team_update_config(int(cid), **{k: v for k, v in payload.items() if k in db._TEAM_CONFIG_FIELDS})
        return jsonify({"id": int(cid), "email": fields["email"], "plan_type": fields["plan_type"],
                        "workspace_id": fields["workspace_id"]})
    new_id = db.team_add_config(db.team_inherit_defaults(payload))
    return jsonify({"id": new_id, "email": fields["email"], "plan_type": fields["plan_type"],
                    "workspace_id": fields["workspace_id"]})


@app.post("/api/team/<int:cid>/import")
def api_team_import_into(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    b = request.get_json(silent=True) or {}
    try:
        fields = team_mod.import_master_session(
            cookie=b.get("cookie") or "", access_token=b.get("access_token") or "",
            workspace_id=(b.get("workspace_id") or "").strip())
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    base = str(cfg.get("name") or fields["email"] or "")
    new_name = _name_with_import_expiry(base, fields["token_override"], fields["workspace_id"])
    db.team_update_config(cid, token_override=fields["token_override"], token_exp=fields["token_exp"],
                          cookie=fields["cookie"], workspace_id=fields["workspace_id"], name=new_name)
    return jsonify({"ok": True, "email": fields["email"], "plan_type": fields["plan_type"],
                    "workspace_id": fields["workspace_id"]})


@app.get("/api/team/<int:cid>/snapshot")
def api_team_snapshot(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    except Exception as exc:  # noqa: BLE001
        return err(502, f"构建团队连接失败: {type(exc).__name__}: {exc}")
    try:
        snap = api.snapshot()
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    except Exception as exc:  # noqa: BLE001
        return err(502, f"snapshot 异常: {type(exc).__name__}: {exc}")
    finally:
        team_mod.close_api(api)
    return jsonify({
        "config": _team_cfg_public(cfg),
        "users": snap.get("users", []),
        "invites": snap.get("invites", []),
        "seats": snap.get("seats", {}),
        "subscription": snap.get("subscription", {}),
        "me": snap.get("me", {}),
        "tracked": db.team_list_seats(cid),
    })


@app.get("/api/team/<int:cid>/premium-seat-cost")
def api_team_premium_seat_cost(cid: int):
    """查询新增 1 个高级席位（prolite）的费用预览，只读不提交。"""
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    try:
        result = team_mod.premium_seat_cost(api)
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    finally:
        team_mod.close_api(api)
    return jsonify(result)


@app.post("/api/team/<int:cid>/iq-test")
def api_team_iq_test(cid: int):
    """随机抽一个本车成员号，跑确定性题库出量化分数（走代理，只读）。"""
    import iqtest as iq_mod
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except (team_mod.TeamError, RuntimeError) as exc:
        return err(400, str(exc))
    try:
        lp = get_local_proxy()
        proxy_url = lp.url() if lp else ""  # 走本地代理；无本地代理则直连
        want_email = ((request.get_json(silent=True) or {}).get("email") or "").strip().lower()
        try:
            if want_email:
                member_emails = {(u.get("email") or "").lower() for u in api.all_users()}
                if want_email not in member_emails:
                    return err(400, f"{want_email} 不是本车成员")
                acc = next((a for a in db.list_accounts() if a["email"].strip().lower() == want_email and a.get("access_token")), None)
                if not acc:
                    return err(400, f"{want_email} 未导入控制台或没有 token")
            else:
                acc = iq_mod.pick_random_member_account(cfg, api)
        except iq_mod.IQError as exc:
            return err(400, str(exc))
        try:
            res = iq_mod.run_iq_test(cfg, acc, proxy_url)
        except iq_mod.IQError as exc:
            return err(400, str(exc))
    finally:
        team_mod.close_api(api)
    res["id"] = db.iq_save(cid, res)
    db.team_log(cid, "iq_test", res["account"], f"本车智商 {res['score']} 分 ({res['grade']}) · {res['model']}")
    return jsonify(res)


@app.get("/api/team/<int:cid>/iq-candidates")
def api_team_iq_candidates(cid: int):
    """本车成员里「已导入且有 token」的可抽测账号。"""
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except (team_mod.TeamError, RuntimeError) as exc:
        return err(400, str(exc))
    try:
        member_emails = {(u.get("email") or "").lower() for u in api.all_users()}
        cands = sorted(a["email"] for a in db.list_accounts()
                       if a["email"].strip().lower() in member_emails and a.get("access_token"))
    finally:
        team_mod.close_api(api)
    return jsonify({"candidates": cands})


@app.get("/api/team/<int:cid>/iq-latest")
def api_team_iq_latest(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    return jsonify({"latest": db.iq_latest(cid), "history": db.iq_history(cid)})


@app.post("/api/team/<int:cid>/fp-test")
def api_team_fp_test(cid: int):
    """模型指纹测试（Dubias 数字分布）：抽成员号采样 3 题，lmfpd 离线评分出排名。"""
    import fptest as fp_mod
    import iqtest as iq_mod
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except (team_mod.TeamError, RuntimeError) as exc:
        return err(400, str(exc))
    try:
        lp = get_local_proxy()
        proxy_url = lp.url() if lp else ""  # 走本地代理；无本地代理则直连
        want_email = ((request.get_json(silent=True) or {}).get("email") or "").strip().lower()
        try:
            if want_email:
                member_emails = {(u.get("email") or "").lower() for u in api.all_users()}
                if want_email not in member_emails:
                    return err(400, f"{want_email} 不是本车成员")
                acc = next((a for a in db.list_accounts() if a["email"].strip().lower() == want_email and a.get("access_token")), None)
                if not acc:
                    return err(400, f"{want_email} 未导入控制台或没有 token")
            else:
                acc = iq_mod.pick_random_member_account(cfg, api)
        except iq_mod.IQError as exc:
            return err(400, str(exc))
        try:
            res = fp_mod.run_fp_test(cfg, acc, proxy_url)
        except fp_mod.FPError as exc:
            return err(400, str(exc))
    finally:
        team_mod.close_api(api)
    res["id"] = db.fp_save(cid, res)
    prob = f" ({res['probability']:.0%})" if res.get("probability") else ""
    db.team_log(cid, "fp_test", res["account"], f"模型指纹 → {res.get('prediction') or res.get('decision')}{prob} · {res['model']}")
    return jsonify(res)


@app.post("/api/team/<int:cid>/full-check")
def api_team_full_check(cid: int):
    """降智全检：同一账号并行跑鹈鹕图 + 数字指纹，一边失败不影响另一边。"""
    import fptest as fp_mod
    import iqtest as iq_mod
    from concurrent.futures import ThreadPoolExecutor
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except (team_mod.TeamError, RuntimeError) as exc:
        return err(400, str(exc))
    try:
        lp = get_local_proxy()
        proxy_url = lp.url() if lp else ""  # 走本地代理；无本地代理则直连
        want_email = ((request.get_json(silent=True) or {}).get("email") or "").strip().lower()
        try:
            if want_email:
                member_emails = {(u.get("email") or "").lower() for u in api.all_users()}
                if want_email not in member_emails:
                    return err(400, f"{want_email} 不是本车成员")
                acc = next((a for a in db.list_accounts() if a["email"].strip().lower() == want_email and a.get("access_token")), None)
                if not acc:
                    return err(400, f"{want_email} 未导入控制台或没有 token")
            else:
                acc = iq_mod.pick_random_member_account(cfg, api)
        except iq_mod.IQError as exc:
            return err(400, str(exc))

        def run_iq():
            try:
                return {"ok": True, "res": iq_mod.run_iq_test(cfg, acc, proxy_url)}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)[:300]}

        def run_fp():
            try:
                return {"ok": True, "res": fp_mod.run_fp_test(cfg, acc, proxy_url)}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)[:300]}

        with ThreadPoolExecutor(max_workers=2) as ex:
            fut_iq = ex.submit(run_iq)
            fut_fp = ex.submit(run_fp)
            iq_r, fp_r = fut_iq.result(), fut_fp.result()
    finally:
        team_mod.close_api(api)

    out: dict[str, Any] = {"account": acc["email"]}
    if iq_r["ok"]:
        res = iq_r["res"]
        res["id"] = db.iq_save(cid, res)
        db.team_log(cid, "iq_test", res["account"], f"本车智商 {res['score']} 分 ({res['grade']}) · {res['model']}")
        out["iq"] = res
    else:
        out["iq_error"] = iq_r["error"]
    if fp_r["ok"]:
        res = fp_r["res"]
        res["id"] = db.fp_save(cid, res)
        prob = f" ({res['probability']:.0%})" if res.get("probability") else ""
        db.team_log(cid, "fp_test", res["account"], f"模型指纹 → {res.get('prediction') or res.get('decision')}{prob} · {res['model']}")
        out["fp"] = res
    else:
        out["fp_error"] = fp_r["error"]
    if "iq" not in out and "fp" not in out:
        return err(400, "两项测试都失败: " + (out.get("iq_error") or ""))
    return jsonify(out)


_BATCH: dict[int, dict[str, Any]] = {}
_batch_lock = threading.Lock()


def _batch_worker(cid: int, cfg: dict[str, Any], accs: list[dict[str, Any]], proxy_url: str, state: dict[str, Any]) -> None:
    import fptest as fp_mod
    import iqtest as iq_mod
    from concurrent.futures import ThreadPoolExecutor

    def check_one(acc):
        def run_iq():
            try:
                return {"ok": True, "res": iq_mod.run_iq_test(cfg, acc, proxy_url)}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)[:300]}

        def run_fp():
            try:
                return {"ok": True, "res": fp_mod.run_fp_test(cfg, acc, proxy_url)}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)[:300]}

        with ThreadPoolExecutor(max_workers=2) as ex:
            fut_iq = ex.submit(run_iq)
            fut_fp = ex.submit(run_fp)
            iq_r, fp_r = fut_iq.result(), fut_fp.result()

        if iq_r["ok"]:
            res = iq_r["res"]
            res["id"] = db.iq_save(cid, res)
            db.team_log(cid, "iq_test", res["account"], f"本车智商 {res['score']} 分 ({res['grade']}) · {res['model']}")
        else:
            db.team_log(cid, "iq_test", acc["email"], "鹈鹕测试失败: " + iq_r["error"][:80])
        if fp_r["ok"]:
            res = fp_r["res"]
            res["id"] = db.fp_save(cid, res)
            prob = f" ({res['probability']:.0%})" if res.get("probability") else ""
            db.team_log(cid, "fp_test", res["account"], f"模型指纹 → {res.get('prediction') or res.get('decision')}{prob} · {res['model']}")
        else:
            db.team_log(cid, "fp_test", acc["email"], "指纹测试失败: " + fp_r["error"][:80])
        with _batch_lock:
            state["done"] = state.get("done", 0) + 1

    try:
        with ThreadPoolExecutor(max_workers=len(accs)) as ex:
            list(ex.map(check_one, accs))
    finally:
        with _batch_lock:
            state["running"] = False
        db.team_log(cid, "batch_check", "", f"全车批量检测结束 {state.get('done', 0)}/{len(accs)} 号")


@app.post("/api/team/<int:cid>/full-check-all")
def api_team_full_check_all(cid: int):
    """全车批量检测（异步）：立即返回，前端轮询 batch-status 逐号看结果。"""
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    with _batch_lock:
        old = _BATCH.get(cid)
        if old and old.get("running"):
            return jsonify({"started": True, "since": old["since"], "accounts": old["accounts"], "already": True})
    try:
        api = team_mod.build_api(cfg)
    except (team_mod.TeamError, RuntimeError) as exc:
        return err(400, str(exc))
    try:
        member_emails = {(u.get("email") or "").lower() for u in api.all_users()}
        accs = [a for a in db.list_accounts()
                if a["email"].strip().lower() in member_emails and a.get("access_token")]
        if not accs:
            return err(400, "本车成员里没有已导入且有 token 的账号")
    finally:
        team_mod.close_api(api)

    lp = get_local_proxy()
    proxy_url = lp.url() if lp else ""
    since = int(time.time()) - 2
    state: dict[str, Any] = {"running": True, "since": since, "total": len(accs),
                             "accounts": [a["email"] for a in accs], "done": 0}
    with _batch_lock:
        _BATCH[cid] = state
    threading.Thread(target=_batch_worker, args=(cid, cfg, accs, proxy_url, state), daemon=True).start()
    db.team_log(cid, "batch_check", "", f"全车批量检测启动，共 {len(accs)} 号")
    return jsonify({"started": True, "since": since, "accounts": state["accounts"]})


@app.get("/api/team/<int:cid>/batch-latest")
def api_team_batch_latest(cid: int):
    """每号最新一条鹈鹕/指纹结果（按账号去重），供常驻结果表展示。"""
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    return jsonify({"iq": db.iq_since(cid, 0), "fp": db.fp_since(cid, 0)})


@app.get("/api/team/<int:cid>/batch-status")
def api_team_batch_status(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    since = int(request.args.get("since") or 0)
    with _batch_lock:
        state = dict(_BATCH.get(cid) or {})
    return jsonify({
        "running": bool(state.get("running")),
        "since": since or state.get("since") or 0,
        "accounts": state.get("accounts") or [],
        "iq": db.iq_since(cid, since),
        "fp": db.fp_since(cid, since),
    })


@app.get("/api/team/<int:cid>/fp-latest")
def api_team_fp_latest(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    return jsonify({"latest": db.fp_latest(cid), "history": db.fp_history(cid)})


@app.get("/api/team/<int:cid>/export-seats")
def api_team_export_seats(cid: int):
    """导出高级席位 token —— sub2api 整包备份格式（proxies/accounts 结构），可直接导入 sub2api。"""
    import datetime
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except (team_mod.TeamError, RuntimeError) as exc:
        return err(400, str(exc))
    try:
        members = [u for u in api.all_users() if (u.get("seat_type") or "") == "prolite"]
    finally:
        team_mod.close_api(api)
    now = int(time.time())
    accounts = []
    skipped = []
    all_accs = db.list_accounts()
    included_ids = set()
    for u in members:
        em = (u.get("email") or "").strip().lower()
        acc = next((a for a in all_accs if a["email"].strip().lower() == em), None)
        if not acc or not acc.get("access_token"):
            skipped.append(em)
            continue
        included_ids.add(acc["id"])
        accounts.append(_sub2api_backup_entry(acc, now))
    # 兜底：成员列表里 email 为 null 的席位（接受后未同步）——
    # 凡是 token 绑在本团队 workspace 的账号都应导出
    ws_full = (cfg.get("workspace_id") or "").strip()
    live_seat_emails = {
        (s.get("email") or "").strip().lower()
        for s in db.team_list_seats(cid)
        if s.get("status") in ("active", "invited")
    }
    if ws_full:
        for acc in all_accs:
            if acc["id"] in included_ids or not acc.get("access_token"):
                continue
            if acc["email"].strip().lower() not in live_seat_emails:
                continue
            if (acc.get("chatgpt_account_id") or "").startswith(ws_full[:13]):
                included_ids.add(acc["id"])
                accounts.append(_sub2api_backup_entry(acc, now))
    payload = _sub2api_backup_payload(accounts)
    fname = "sub2api-" + datetime.datetime.now().strftime("%Y%m%d%H%M%S") + ".json"
    resp = jsonify(payload)
    resp.headers["Content-Disposition"] = f'attachment; filename="{fname}"'
    if skipped:
        db.team_log(cid, "export", "", f"导出席位 token {len(accounts)} 个，跳过无 token {len(skipped)} 个")
    return resp


@app.get("/api/team/<int:cid>/seats")
def api_team_seats(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    return jsonify(db.team_list_seats(cid))


@app.post("/api/team/<int:cid>/invite")
def api_team_invite(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    b = request.get_json(silent=True) or {}
    raw = [e.strip() for e in (b.get("emails") or []) if str(e).strip()]
    if not raw:
        return err(400, "缺少邮箱")
    emails, imp = team_mod.parse_member_lines(raw)  # email----password----2FA 自动入库
    if not emails:
        return err(400, "没有有效邮箱")
    ttl = b.get("ttl_seconds")
    try:
        res = team_mod.team_invite_now(cfg, emails, ttl_seconds=int(ttl) if ttl is not None else None,
                                       source=(b.get("source") or "manual"),
                                       pipeline_override=bool(b.get("auto_pipeline")))
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    return jsonify({"ok": True, "result": res, "credentials": imp})


@app.post("/api/team/<int:cid>/remove")
def api_team_remove(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    b = request.get_json(silent=True) or {}
    emails = [e.strip() for e in (b.get("emails") or []) if str(e).strip()]
    if not emails:
        return err(400, "缺少邮箱")
    try:
        results = team_mod.team_remove_now(cfg, emails)
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    return jsonify({"ok": True, "results": results})


@app.post("/api/team/<int:cid>/kick-premium")
def api_team_kick_premium(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        result = team_mod.kick_all_premium(cfg)
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    except Exception as exc:  # noqa: BLE001
        return err(502, f"批量踢除异常: {type(exc).__name__}: {exc}")
    return jsonify({"ok": True, **result})


@app.post("/api/team/<int:cid>/schedule")
def api_team_schedule(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    b = request.get_json(silent=True) or {}
    email = (b.get("email") or "").strip()
    if not email:
        return err(400, "缺少邮箱")
    now_ts = db.now()
    kick_at = b.get("kick_at")
    if kick_at is None and b.get("kick_in_seconds") is not None:
        kick_at = now_ts + int(b["kick_in_seconds"])
    schedule_invite_at = b.get("schedule_invite_at")
    if schedule_invite_at is None and b.get("invite_in_seconds") is not None:
        schedule_invite_at = now_ts + int(b["invite_in_seconds"])
    kick_at = int(kick_at) if kick_at else None
    schedule_invite_at = int(schedule_invite_at) if schedule_invite_at else None
    if kick_at is None and schedule_invite_at is None:
        return err(400, "至少要设置 kick_at/kick_in_seconds 或 schedule_invite_at/invite_in_seconds")
    ttl = b.get("ttl_seconds")
    seat = team_mod.team_schedule(cfg, email, kick_at=kick_at, schedule_invite_at=schedule_invite_at,
                                  source=(b.get("source") or "manual"),
                                  ttl_seconds=int(ttl) if ttl is not None else None)
    return jsonify({"ok": True, "seat": seat})


@app.post("/api/team/<int:cid>/queue")
def api_team_queue(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    b = request.get_json(silent=True) or {}
    raw = [e.strip() for e in (b.get("emails") or []) if str(e).strip()]
    if not raw:
        return err(400, "缺少邮箱")
    emails, imp = team_mod.parse_member_lines(raw)  # 支持 email----password----2FA 自动入库
    if not emails:
        return err(400, "没有有效邮箱")
    now_ts = db.now()
    delay = int(b.get("invite_in_seconds") or 0)
    ttl = b.get("ttl_seconds")
    out = []
    for e in emails:
        seat = db.team_find_seat(cid, e)
        fields = {"status": "queued", "source": "rotation", "schedule_invite_at": (now_ts + delay) if delay > 0 else 0,
                  "seat_type": (db.team_get_config(cid) or {}).get("seat_type") or "prolite"}
        if ttl is not None:
            fields["kick_at"] = 0
        if seat and seat["status"] not in ("invited", "active"):
            db.team_update_seat(seat["id"], **fields)
            out.append(db.team_get_seat(seat["id"]))
        elif not seat:
            fields["email"] = e
            sid = db.team_add_seat(cid, fields)
            out.append(db.team_get_seat(sid))
        else:
            out.append(seat)
    db.team_log(cid, "queue", "", f"加入轮换队列 {len(emails)} 个邮箱（凭证入库 {imp['imported']} 新/{imp['updated']} 更新）")
    return jsonify({"ok": True, "seats": out, "credentials": imp})


@app.delete("/api/team/<int:cid>/seats/<int:sid>")
def api_team_delete_seat(cid: int, sid: int):
    seat = db.team_get_seat(sid)
    if not seat or seat["config_id"] != cid:
        return err(404, "席位不存在")
    db.team_delete_seat(sid)
    return jsonify({"ok": True})


@app.post("/api/team/<int:cid>/run")
def api_team_run(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return err(404, "配置不存在")
    try:
        team_mod.scheduler.tick(cfg)
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    return jsonify({"ok": True, "seats": db.team_list_seats(cid)})


@app.get("/api/team/<int:cid>/logs")
def api_team_logs(cid: int):
    if not db.team_get_config(cid):
        return err(404, "配置不存在")
    return jsonify(db.team_logs(cid, int(request.args.get("limit", 500)),
                                full=request.args.get("full") == "1"))


@app.get("/api/revive/logs")
def api_revive_logs():
    return jsonify(db.revive_logs(int(request.args.get("limit", 400))))


@app.delete("/api/team/<int:cid>/logs")
def api_team_clear_logs(cid: int):
    db.team_clear_logs(cid)
    return jsonify({"ok": True})


# ------------------------------ 母号到期时间查询 ------------------------------
def _query_one_master(token: str) -> dict[str, Any]:
    """单个母号 token/session → 订阅到期信息。不入库，纯查询。"""
    import team as team_mod
    token = team_mod.extract_access_token(token)
    row: dict[str, Any] = {"token_preview": token[:24] + "…"}
    if not token:
        row["error"] = "空行"
        return row
    info = team_mod.token_info(token)
    email = info.get("email") or ""
    ws = info.get("chatgpt_account_id") or ""
    row.update({"email": email, "workspace_id": ws,
                "plan_type": info.get("plan_type", ""),
                "token_exp": info.get("exp") or 0})
    if not ws:
        row["error"] = "token 里解析不出 workspace（非团队 token？）"
        return row
    try:
        spec, _ = resolve_account_spec("", f"masterq-{email or ws}", db.default_proxy())
    except RuntimeError as exc:
        row["error"] = f"代理: {exc}"
        return row
    try:
        with ProxyLease(spec, rotate_sid=False, strict=True) as proxy_url:
            api = team_mod.TeamAPI(token, ws, proxy=proxy_url)
            try:
                sub = api.subscription()
            finally:
                try:
                    api.session.close()
                except Exception:  # noqa: BLE001
                    pass
    except team_mod.TeamError as exc:
        row["error"] = str(exc)[:200]
        return row
    except Exception as exc:  # noqa: BLE001
        row["error"] = f"{type(exc).__name__}: {str(exc)[:160]}"
        return row

    ent = sub.get("entitlement") or {}
    row.update({
        "plan": ent.get("subscription_plan") or sub.get("plan_type") or "",
        "active": bool(ent.get("has_active_subscription")),
        "expires_at": sub.get("active_until") or ent.get("expires_at") or "",
        "renews_at": ent.get("renews_at") or "",
        "cancels_at": ent.get("cancels_at") or "",
        "will_renew": bool((sub.get("last_active_subscription") or {}).get("will_renew")),
        "delinquent": bool(ent.get("is_delinquent")),
        "grace_end": ent.get("grace_period_end_timestamp") or "",
        "billing_period": ent.get("billing_period") or "",
        "seats_in_use": sub.get("seats_in_use"),
        "seats_entitled": sub.get("seats_entitled"),
    })
    return row


@app.post("/api/master/expiry")
def api_master_expiry():
    """（兼容旧端点）批量：每行一个 token/session，查订阅到期。不入库。"""
    import team as team_mod
    body = request.get_json(silent=True) or {}
    raw = body.get("tokens") or ""
    tokens = team_mod.extract_tokens_mixed(raw)
    if not tokens:
        return err(400, "没提取到 token")
    if len(tokens) > 50:
        return err(400, "一次最多 50 个")
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as ex:
        rows = list(ex.map(_query_one_master, tokens))
    rows.sort(key=lambda r: (1, "") if r.get("error") or not r.get("expires_at") else (0, r["expires_at"]))
    return jsonify({"ok": True, "rows": rows})


# ------------------------------ 母号库（累积导入 + 到期排序） ------------------------------
@app.post("/api/masters/import")
def api_masters_import():
    """混合粘贴导入：自动提取全部 token 入库（按 token 去重，可多次累加）。"""
    import team as team_mod
    body = request.get_json(silent=True) or {}
    text = body.get("text") or ""
    tokens = team_mod.extract_tokens_mixed(text)
    if not tokens:
        return err(400, "没提取到 access token —— 检查粘贴内容")
    added, dup = 0, 0
    for tok in tokens:
        info = team_mod.token_info(tok)
        is_new, _ = db.master_add(tok, info.get("email") or "", info.get("chatgpt_account_id") or "")
        if is_new:
            added += 1
        else:
            dup += 1
    return jsonify({"ok": True, "added": added, "duplicate": dup, "total_extracted": len(tokens)})


@app.get("/api/masters")
def api_masters_list():
    rows = db.master_list()
    for r in rows:
        r.pop("token", None)  # 列表不回传 token
    return jsonify({"rows": rows})


@app.post("/api/masters/query")
def api_masters_query():
    """查询全部（或指定 ids）母号到期时间，结果写库缓存。并发4路。"""
    body = request.get_json(silent=True) or {}
    ids = body.get("ids") or []
    all_rows = db.master_list()
    if ids:
        idset = {int(x) for x in ids}
        targets = [r for r in all_rows if r["id"] in idset]
    else:
        targets = all_rows
    if not targets:
        return err(400, "母号库为空，先导入")

    def _one(m):
        row = _query_one_master(m["token"])
        row["id"] = m["id"]
        fields = {
            "email": row.get("email") or m["email"],
            "workspace_id": row.get("workspace_id") or m["workspace_id"],
            "plan": row.get("plan", ""), "expires_at": row.get("expires_at", ""),
            "renews_at": row.get("renews_at", ""), "cancels_at": row.get("cancels_at", ""),
            "will_renew": 1 if row.get("will_renew") else 0,
            "delinquent": 1 if row.get("delinquent") else 0,
            "grace_end": row.get("grace_end", ""), "billing_period": row.get("billing_period", ""),
            "seats_in_use": row.get("seats_in_use"), "seats_entitled": row.get("seats_entitled"),
            "query_error": row.get("error", ""), "queried_at": int(time.time()),
        }
        db.master_update(m["id"], **fields)
        return row

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as ex:
        rows = list(ex.map(_one, targets))
    rows.sort(key=lambda r: (1, "") if r.get("error") or not r.get("expires_at") else (0, r["expires_at"]))
    return jsonify({"ok": True, "rows": rows})


@app.delete("/api/masters/<int:mid>")
def api_masters_delete(mid: int):
    db.master_delete(mid)
    return jsonify({"ok": True})


# ------------------------------ sub2api 号池联动守望 ------------------------------
_pw_lock = threading.Lock()
_pw_last: dict[str, Any] = {}

# 持久化状态（db settings pw_state_v1）—— 重启不丢：
# { aid: {"job": 在飞任务id, "cool": 推回成功ts, "hard": 硬失败次数, "hard_ts": 最后硬失败ts,
#         "tran": 连续瞬时失败次数, "next_retry": 退避到期ts, "push": 待补推标记, "push_n": 补推次数} }
_PW_STATE_KEY = "pw_state_v1"


def _pw_load() -> dict:
    try:
        raw = json.loads(db.get_setting(_PW_STATE_KEY, "{}") or "{}")
        return {int(k): v for k, v in raw.items() if isinstance(v, dict)}
    except Exception:  # noqa: BLE001
        return {}


def _pw_save(st: dict) -> None:
    try:
        db.set_setting(_PW_STATE_KEY, json.dumps({str(k): v for k, v in st.items()}, separators=(",", ":")))
    except Exception:  # noqa: BLE001
        pass


_PW_TRANSIENT_KEYS = (
    "ssl", "eof", "timeout", "timed out", "connection", "aborted", "reset",
    "10053", "10054", "10060", "10061", "502", "503", "504", "proxy", "tunnel",
    "network", "unreachable", "max retries", "broken pipe", "refused", "chunked",
    "remote end closed", "bad gateway", "temporarily",
    # HTTP 403 在 auth 链路各步几乎都是 CF/边缘按出口IP拦的, 与账号死活无关
    # (真正的死号是 account_deactivated 等明确语义) —— 按瞬时故障换出口重试,
    # 连错6次仍会折算硬失败, 不会无限烧
    "403",
)


def _pw_is_transient(msg: str) -> bool:
    """瞬时故障（代理/网络抖动）—— 不计入硬熔断，走退避重试。"""
    m = (msg or "").lower()
    return any(k in m for k in _PW_TRANSIENT_KEYS)


def _pw_backoff(tran: int) -> int:
    """瞬时失败退避秒数：5m → 10m → 20m → 30m（封顶）。"""
    return min(300 * (2 ** max(0, tran - 1)), 1800)


def _email_in_team(email: str) -> bool:
    """该邮箱是否有任何仍在团的席位（kicked/canceled/failed 一律视为已下车）。"""
    email = (email or "").strip().lower()
    for cfg in db.team_list_configs():
        try:
            seats = db.team_list_seats(int(cfg["id"]))
        except Exception:  # noqa: BLE001
            continue
        for s in seats:
            if s["email"].strip().lower() == email and (s.get("status") or "") not in ("kicked", "canceled", "failed"):
                return True
    return False


def _pw_try_push(acc: dict, summary: dict) -> bool:
    """推回 + 复活复位。成功返回 True。"""
    import sub2api
    r = sub2api.push_account(acc["email"], reason="号池联动重授权完成")
    if not r:
        return False
    summary["pushed"] += 1
    try:
        if sub2api.reactivate_account(acc["email"]):
            summary["reactivated"] = summary.get("reactivated", 0) + 1
    except Exception:  # noqa: BLE001
        pass
    return True


def _poolwatch_cycle() -> dict:
    """一轮联动：扫 sub2api error 账号 → 本地匹配 → 直接完整重授权 → 成功后推回。

    冗余设计（抗网络波动）：
    - 失败分类：瞬时故障（SSL/超时/代理断流）退避重试 5m→10m→20m→30m 最多 6 次，
      不烧硬熔断预算；连续 6 次瞬时失败才折算 1 次硬失败
    - 硬失败（密码错/封号类）2 次 24h 熔断（老规矩）
    - 首次瞬时失败后自动给账号开 rotate_sid —— 每次重试换新出口 IP，不重蹈覆辙
    - 授权成功但推回失败 → 下轮只补推不重新授权（token 链是新的，别浪费）
    - 全部状态持久化到 db，控制台重启不丢进度、不丢熔断、不丢冷却
    - 不碰本地 RT；推回后 1m 冷却
    """
    import sub2api
    summary: dict[str, Any] = {"at": int(time.time()), "seen": 0, "pushed": 0,
                               "reauth": 0, "inflight": 0, "skipped": 0, "errors": []}
    try:
        err_accs = sub2api.list_error_accounts()
    except Exception as exc:  # noqa: BLE001
        summary["errors"].append(f"拉取 error 账号失败: {str(exc)[:160]}")
        return summary

    local = {a["email"].strip().lower(): a for a in db.list_accounts()}
    now = int(time.time())
    st = _pw_load()
    dirty = False

    # ── 阶段0：pipeline 推池失败的自动补推队列 ─────────────────────
    # pipeline 末步推池失败(429/超时/断流)会挂进 push_pending_v1,
    # 这里每分钟扫一遍退避重试, 20次还不行才放弃留痕 —— 不再需要手动对账补推
    try:
        pend = json.loads(db.get_setting("push_pending_v1", "{}") or "{}")
    except Exception:  # noqa: BLE001
        pend = {}
    if pend:
        dirty_p = False
        for em, ent in list(pend.items()):
            if now < int(ent.get("next") or 0):
                continue
            n = int(ent.get("n") or 0)
            cid = int(ent.get("cfg") or 0)
            if n >= 20:
                pend.pop(em, None)
                dirty_p = True
                if cid:
                    db.team_log(cid, "push_giveup", em, "自动补推20次仍失败, 放弃: " + str(ent.get("err") or "")[:120])
                continue
            if not _email_in_team(em):
                # 席位已下车 —— 不补了, 僵尸清理由踢人链路负责
                pend.pop(em, None)
                dirty_p = True
                continue
            try:
                r = sub2api.push_account(em, reason="自动补推")
                if r and (r.get("created") or r.get("updated")):
                    pend.pop(em, None)
                    dirty_p = True
                    summary["repush"] = summary.get("repush", 0) + 1
                    if cid:
                        db.team_log(cid, "auto_repush", em, "推池失败自动补推成功")
                    time.sleep(2)  # 温和串行, 防自造429
                    continue
                raise RuntimeError("push_account 未生效(无分组或无token)")
            except Exception as exc:  # noqa: BLE001
                ent["n"] = n + 1
                ent["next"] = now + min(60 * (n + 1), 600)
                ent["err"] = str(exc)[:150]
                dirty_p = True
                summary["repush_wait"] = summary.get("repush_wait", 0) + 1
                time.sleep(1)
        if dirty_p:
            db.set_setting("push_pending_v1", json.dumps(pend, separators=(",", ":")))

    # ── 阶段1：收尾在飞任务 ─────────────────────────────────────────
    for aid, ent in list(st.items()):
        jid = ent.get("job")
        if not jid:
            continue
        job = db.get_job(int(jid))
        if not job or job.get("status") not in ("success", "failed"):
            continue  # 还在跑
        ent.pop("job", None)
        dirty = True
        if job.get("status") == "success":
            acc = db.get_account(aid)
            if acc and acc.get("access_token"):
                if not _email_in_team(acc["email"]):
                    # 在飞期间被踢下车：授权拿到的是个人空间 free token,
                    # 推回=造僵尸 → 结果作废, 顺手删池内条目, 不留重试状态
                    try:
                        if sub2api.delete_account(acc["email"]):
                            summary["zombie"] = summary.get("zombie", 0) + 1
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    try:
                        if _pw_try_push(acc, summary):
                            # 全绿：清失败计数，进 1m 冷却
                            ent.clear()
                            ent["cool"] = now
                        else:
                            ent["push"] = 1  # 推回没生效，下轮补推
                            ent["push_n"] = 0
                    except Exception as exc:  # noqa: BLE001
                        ent["push"] = 1
                        ent["push_n"] = 0
                        summary["errors"].append(f"{acc['email']} 推回失败(将补推): {str(exc)[:120]}")
        else:
            msg = str(job.get("message") or job.get("error") or "")
            if "403" in msg:
                # 403 = CF/边缘按出口IP拦截, 与账号死活无关 ——
                # 不进退避不烧熔断, 开 rotate_sid 换出口, 下轮直接重试
                ent.pop("next_retry", None)
                try:
                    acc = db.get_account(aid)
                    if acc and not acc.get("rotate_sid"):
                        db.update_account(aid, rotate_sid=1)
                except Exception:  # noqa: BLE001
                    pass
            elif _pw_is_transient(msg):
                ent["tran"] = int(ent.get("tran") or 0) + 1
                if ent["tran"] >= 6:
                    # 连续 6 次瞬时失败 ≈ 这号/这条链路真有问题，折算 1 次硬失败
                    ent["hard"] = int(ent.get("hard") or 0) + 1
                    ent["hard_ts"] = now
                    ent["tran"] = 0
                    ent.pop("next_retry", None)
                    summary["errors"].append(f"aid{aid} 连续6次瞬时失败，折算硬失败: {msg[:80]}")
                else:
                    ent["next_retry"] = now + _pw_backoff(ent["tran"])
                    # 开 rotate_sid：下次重试换新出口，不在同一个烂出口上反复撞
                    try:
                        acc = db.get_account(aid)
                        if acc and not acc.get("rotate_sid"):
                            db.update_account(aid, rotate_sid=1)
                    except Exception:  # noqa: BLE001
                        pass
            else:
                ent["hard"] = int(ent.get("hard") or 0) + 1
                ent["hard_ts"] = now
                ent["tran"] = 0
                ent.pop("next_retry", None)
                summary["errors"].append(f"aid{aid} 硬失败({ent['hard']}次): {msg[:80]}")

    # ── 阶段2：扫描 error 账号 ──────────────────────────────────────
    for ea in err_accs:
        summary["seen"] += 1
        email = (ea.get("email") or "").strip().lower()
        acc = local.get(email)
        if not acc:
            summary["skipped"] += 1
            continue
        if not _email_in_team(email):
            summary["skipped"] += 1
            summary["offteam"] = summary.get("offteam", 0) + 1
            # 下车号还在池里报错 = 僵尸条目, 顺手删除不占位
            try:
                if sub2api.delete_account(email):
                    summary["zombie"] = summary.get("zombie", 0) + 1
            except Exception:  # noqa: BLE001
                pass
            continue
        aid = acc["id"]
        ent = st.setdefault(aid, {})
        if ent.get("job"):
            summary["inflight"] += 1
            continue

        # 授权已成功但推回失败 → 只补推，不重新授权
        if ent.get("push"):
            try:
                if _pw_try_push(acc, summary):
                    ent.clear()
                    ent["cool"] = now
                    dirty = True
                    continue
            except Exception:  # noqa: BLE001
                pass
            ent["push_n"] = int(ent.get("push_n") or 0) + 1
            dirty = True
            if ent["push_n"] < 6:
                summary["skipped"] += 1
                continue
            # 补推 6 次都不行 —— 放弃补推，走回完整重授权路
            ent.pop("push", None)
            ent.pop("push_n", None)

        if now - int(ent.get("cool") or 0) < 60:
            summary["skipped"] += 1
            continue
        if int(ent.get("hard") or 0) >= 2 and now - int(ent.get("hard_ts") or 0) < 86400:
            summary["skipped"] += 1
            summary["breaker"] = summary.get("breaker", 0) + 1
            continue
        if now < int(ent.get("next_retry") or 0):
            summary["skipped"] += 1
            summary["backoff"] = summary.get("backoff", 0) + 1
            continue
        if not (acc.get("password") and acc.get("totp_secret")):
            summary["skipped"] += 1
            continue
        try:
            job_id = manager.submit(aid)
            ent["job"] = int(job_id)
            dirty = True
            summary["reauth"] += 1
        except Exception as exc:  # noqa: BLE001
            summary["errors"].append(f"{email} 重授权提交失败: {str(exc)[:120]}")

    # ── 阶段3：清扫坟墓（24h 无活动的空条目） ───────────────────────
    for aid, ent in list(st.items()):
        if not ent.get("job") and not ent.get("push") and not ent.get("tran"):
            ref = max(int(ent.get("cool") or 0), int(ent.get("hard_ts") or 0), int(ent.get("next_retry") or 0))
            if now - ref > 86400:
                st.pop(aid, None)
                dirty = True
    if dirty or st:
        _pw_save(st)
    return summary


def _poolwatch_loop() -> None:
    global _pw_last
    while True:
        try:
            interval = max(60.0, float(db.get_setting("s2pool_interval", "5") or 5) * 60)
        except (TypeError, ValueError):
            interval = 300.0
        time.sleep(interval)
        if db.get_setting("s2pool_watch", "0") != "1":
            continue
        try:
            import sub2api
            if not sub2api.configured():
                continue
            _pw_last = _poolwatch_cycle()
            db.set_setting("s2pool_last", json.dumps(_pw_last, ensure_ascii=False))
        except Exception as exc:  # noqa: BLE001
            _pw_last = {"at": int(time.time()), "errors": [f"守望异常: {str(exc)[:160]}"]}


@app.get("/api/sub2api/poolwatch")
def api_poolwatch_status():
    return jsonify({
        "enabled": db.get_setting("s2pool_watch", "0") == "1",
        "interval": db.get_setting("s2pool_interval", "5"),
        "last": _pw_last or json.loads(db.get_setting("s2pool_last", "{}") or "{}"),
        "inflight": sum(1 for v in _pw_load().values() if v.get("job")),
    })


@app.post("/api/sub2api/poolwatch/run")
def api_poolwatch_run():
    """手动跑一轮（同步，可能耗时几十秒）。"""
    import sub2api
    if not sub2api.configured():
        return err(400, "sub2api 未配置")
    result = _poolwatch_cycle()
    global _pw_last
    _pw_last = result
    return jsonify({"ok": True, "result": result})


threading.Thread(target=_poolwatch_loop, name="s2pool-watch", daemon=True).start()
# ── 高级席位自动支付（payauto）─────────────────────────────────
def _pay_context(cid: int):
    cfg = db.team_get_config(cid)
    if not cfg:
        return None, None, err(404, "配置不存在")
    try:
        api = team_mod.build_api(cfg)
    except team_mod.TeamError as exc:
        return cfg, None, err(400, str(exc))
    return cfg, api, None


def _pay_quantities(api, target_prolite: int):
    sub = api.subscription()
    cap = sub.get("seat_capacity") or []
    cur_default = team_mod._renewal_count(cap, "default")
    cur_prolite = team_mod._renewal_count(cap, "prolite")
    return cur_default, cur_prolite


@app.post("/api/team/<int:cid>/pay/preview")
def api_team_pay_preview(cid: int):
    """指定 prolite 目标总数的金额预览, 只读不产生变更。"""
    cfg, api, e = _pay_context(cid)
    if e:
        return e
    b = request.get_json(silent=True) or {}
    target = int(b.get("prolite_qty") or 0)
    try:
        cur_default, cur_prolite = _pay_quantities(api, 0)
        if target <= cur_prolite:
            return err(400, f"目标数({target})必须大于当前高级席位数({cur_prolite})")
        import payauto
        pv = payauto.preview_update(api, cfg["workspace_id"], cur_default, target)
        return jsonify({
            "ok": True,
            "amount_minor": pv["amount"],
            "currency": (pv["currency"] or "usd").upper(),
            "card": pv["card"],
            "current_prolite": cur_prolite,
            "target_prolite": target,
            "current_default": cur_default,
            "has_payment_method": bool(pv["card"]),
        })
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    finally:
        team_mod.close_api(api)


@app.post("/api/team/<int:cid>/pay/execute")
def api_team_pay_execute(cid: int):
    """确认付款执行。安全双检: 服务端重新预览, 金额与用户确认值不一致则中止。"""
    cfg, api, e = _pay_context(cid)
    if e:
        return e
    b = request.get_json(silent=True) or {}
    target = int(b.get("prolite_qty") or 0)
    expect = int(b.get("expect_amount_minor") or -1)
    use_new_card = bool(b.get("use_new_card"))
    import payauto
    try:
        cur_default, cur_prolite = _pay_quantities(api, 0)
        if target <= cur_prolite:
            return err(400, f"目标数({target})必须大于当前高级席位数({cur_prolite})")
        # 双检: 重新预览, 涨价才中止, 降价/不变直接放行
        pv = payauto.preview_update(api, cfg["workspace_id"], cur_default, target)
        if expect >= 0 and int(pv["amount"]) > expect:
            return err(409, f"金额上涨: 确认时 {expect} 现在 {pv['amount']}, 已中止未扣款, 请重新预览")
        pm_id = None
        prev_default = None
        pm_added_by_us = False
        if use_new_card:
            card = {k: db.get_setting(f"pay_card_{k}") for k in
                    ("number", "cvc", "exp_year", "exp_month", "name", "line1", "city", "state", "postal_code", "country")}
            if not card.get("number") or not card.get("cvc"):
                return err(400, "新卡信息不完整, 先在设置区填卡")
            # 加卡前记下原默认卡 —— 付完要恢复+焚毁新卡
            try:
                pmdata = payauto.list_payment_methods(api, cfg["workspace_id"])
                prev_default = pmdata.get("default_payment_method_id") or (pmdata.get("default_payment_methods") or {}).get("subscription")
                # 卡已在 workspace 里(比如手动绑过) → 直接复用,
                # 跳过 stripe confirm 这个 Radar 敏感环节 —— 裸API无设备指纹极易被误判盗刷
                last4 = str(card.get("number") or "").replace(" ", "")[-4:]
                for m in (pmdata.get("payment_methods") or []):
                    if not isinstance(m, dict):
                        continue
                    mcard = m.get("card") or m
                    if str(mcard.get("last4") or "") == last4 and last4:
                        pm_id = str(m.get("id") or m.get("payment_method_id") or "")
                        db.team_log(cid, "pay", "", f"卡尾号{last4}已在库, 复用 {pm_id} 跳过绑卡验证")
                        break
            except Exception:  # noqa: BLE001
                prev_default = None
            if not pm_id:
                pm_id = payauto.add_card(api, cfg["workspace_id"], card)
                pm_added_by_us = True
        res = payauto.execute_update(api, cfg["workspace_id"], cur_default, target,
                                     pv["flow_id"], pv["mutation_attempt_id"],
                                     payment_method_id=pm_id)
        db.team_log(cid, "pay", "", f"高级席位 {cur_prolite}→{target} 扣款执行 amount={pv['amount']}{pv['currency']} pm={pm_id or '默认卡'}")
        # 付完即焚: 恢复原默认卡 → 删新卡 (仅限本次新加的卡; 复用已有卡绝不删 —— 那是用户手动绑的)
        cleanup: dict[str, Any] = {}
        auto_cleanup = bool(b.get("auto_cleanup", True))
        if use_new_card and pm_id and auto_cleanup and pm_added_by_us:
            if prev_default and prev_default != pm_id:
                try:
                    payauto.set_default_card(api, cfg["workspace_id"], prev_default)
                    cleanup["default_restored"] = True
                except Exception as exc:  # noqa: BLE001
                    cleanup["default_restore_error"] = str(exc)[:120]
            try:
                payauto.delete_card(api, cfg["workspace_id"], pm_id)
                # 删后验证: 重新列卡确认这张卡真的没了
                try:
                    remain = payauto.list_payment_methods(api, cfg["workspace_id"]).get("payment_methods") or []
                    cleanup["verified"] = all((m.get("id") or m.get("payment_method_id")) != pm_id for m in remain)
                except Exception:  # noqa: BLE001
                    cleanup["verified"] = None
                cleanup["deleted"] = True
                db.team_log(cid, "card_burn", "", f"付完即焚: 新卡 {pm_id} 已删(验证{'通过' if cleanup['verified'] else '存疑'}), 默认卡恢复 {prev_default}")
            except Exception as exc:  # noqa: BLE001
                cleanup["delete_error"] = str(exc)[:120]
        return jsonify({"ok": True, "charged_minor": pv["amount"], "currency": pv["currency"],
                        "pm": pm_id or "default", "cleanup": cleanup, "result": res})
    except payauto.PayError as exc:
        db.team_log(cid, "pay_fail", "", str(exc)[:200])
        return err(400, str(exc))
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    finally:
        team_mod.close_api(api)


# ── 卡管理: 列表 / 加卡 / 默认 / 备用 / 删除 ─────────────────────
@app.get("/api/team/<int:cid>/cards")
def api_team_cards_list(cid: int):
    cfg, api, e = _pay_context(cid)
    if e:
        return e
    try:
        import payauto
        data = payauto.list_payment_methods(api, cfg["workspace_id"])
        methods = data.get("payment_methods") or []
        default_pm = data.get("default_payment_method_id") or (data.get("default_payment_methods") or {}).get("subscription")
        cards = []
        for m in methods:
            c = (m.get("card") or m) if isinstance(m, dict) else {}
            pmid = m.get("id") or m.get("payment_method_id")
            cards.append({
                "id": pmid,
                "brand": c.get("brand"), "last4": c.get("last4"),
                "exp_month": c.get("exp_month"), "exp_year": c.get("exp_year"),
                "is_default": pmid == default_pm,
                "is_backup": bool(m.get("is_backup") or m.get("backup")),
                "raw": m,
            })
        return jsonify({"ok": True, "cards": cards})
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    finally:
        team_mod.close_api(api)


@app.post("/api/team/<int:cid>/cards/<action>")
def api_team_cards_action(cid: int, action: str):
    """action: add / default / backup / delete"""
    cfg, api, e = _pay_context(cid)
    if e:
        return e
    b = request.get_json(silent=True) or {}
    import payauto
    try:
        if action == "add":
            card = b.get("card") or {k: db.get_setting(f"pay_card_{k}") for k in
                    ("number", "cvc", "exp_year", "exp_month", "name", "line1", "city", "state", "postal_code", "country")}
            if not card.get("number") or not card.get("cvc"):
                return err(400, "卡信息不完整")
            pm = payauto.add_card(api, cfg["workspace_id"], card)
            db.team_log(cid, "card_add", "", f"加卡成功 pm={pm}")
            return jsonify({"ok": True, "pm": pm})
        pm_id = b.get("payment_method_id") or ""
        if not pm_id:
            return err(400, "缺 payment_method_id")
        if action == "default":
            res = payauto.set_default_card(api, cfg["workspace_id"], pm_id)
        elif action == "backup":
            res = payauto.set_backup_card(api, cfg["workspace_id"], pm_id)
        elif action == "delete":
            res = payauto.delete_card(api, cfg["workspace_id"], pm_id)
        else:
            return err(404, "未知操作")
        db.team_log(cid, f"card_{action}", "", f"{action} {pm_id} → {str(res)[:80]}")
        return jsonify({"ok": True, "result": res})
    except payauto.PayError as exc:
        return err(400, str(exc))
    except team_mod.TeamError as exc:
        return err(400, str(exc))
    finally:
        team_mod.close_api(api)


# ── 母号凭证自动登录导入 ─────────────────────────────────────
@app.post("/api/team/import-creds")
def api_team_import_creds():
    """母号凭证批量导入: 每行 email----password----totp。
    入库(accounts kind=master) → 提交登录任务 → 成功后自动建 team_config(名称带到期)。"""
    b = request.get_json(silent=True) or {}
    lines = (b.get("lines") or "").strip().splitlines()
    submitted, skipped, bad = [], [], []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        import team as team_mod2
        cred = team_mod2.parse_cred_line(raw)
        if not cred or not cred["password"]:
            bad.append({"line": raw[:40], "reason": "缺邮箱或密码"})
            continue
        email, pw, totp = cred["email"], cred["password"], cred["totp"].replace(" ", "").upper()
        if totp and not re.fullmatch(r"[A-Z2-7]+=?", totp):
            bad.append({"line": raw[:40], "reason": f"2FA密钥含非法字符(0/1等, base32只允许A-Z和2-7)"})
            continue
        murl = cred["mail_url"]
        acc = db.find_account_by_email(email)
        if acc:
            db.update_account(int(acc["id"]), password=pw, totp_secret=totp, kind="master",
                              mail_pickup_url=murl or acc.get("mail_pickup_url") or "",
                              status="pending", error="")
            aid = int(acc["id"])
        else:
            aid = db.add_account({
                "email": email, "password": pw, "totp_secret": totp,
                "proxy": "auto", "rotate_sid": 0, "prefer_workspace": "auto", "kind": "master",
                "mail_pickup_url": murl,
            })
        try:
            jid = manager.submit(aid)
            submitted.append({"email": email, "account_id": aid, "job_id": jid})
        except Exception as exc:  # noqa: BLE001
            skipped.append({"email": email, "reason": str(exc)[:80]})
    return jsonify({"submitted": submitted, "skipped": skipped, "bad": bad})


# ── 母号 AT 看门狗：过期自动续/重登 + 到期时间刷名 ─────────────
def _master_watchdog_loop():
    import masterauto
    while True:
        try:
            stats = masterauto.watchdog_scan(manager=manager)
            if any(stats[k] for k in ("refreshed", "relogin", "failed")):
                print(f"[master-watchdog] {stats}", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[master-watchdog] 异常: {exc}", flush=True)
        time.sleep(1800)  # 30 分钟一轮


threading.Thread(target=_master_watchdog_loop, name="master-watchdog", daemon=True).start()


team_mod.scheduler.start()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, threaded=True, debug=False)

