"""Codex 协议授权 Web 控制台 —— Flask 入口。

启动: python app.py [--host 0.0.0.0] [--port 8787]
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request, send_file, send_from_directory

import db
from codex_client import AuthError, CodexAuthClient, refresh_tokens
from manager import JobManager, totp_now
from proxy_chain import ProxyLease, clear_detect_cache, detect_local_proxies, parse_proxy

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
    return send_from_directory(str(STATIC_DIR), "index.html")


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "time": int(time.time())})


# ------------------------------ accounts ----------------------------------
@app.get("/api/accounts")
def api_list_accounts():
    return jsonify([_public_account(a) for a in db.list_accounts()])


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


# --------------------------- one-shot login -------------------------------
@app.post("/api/login")
def api_login():
    body = request.get_json(silent=True) or {}
    spec = (body.get("proxy") or "auto").strip() or "auto"
    rotate = bool(body.get("rotate_sid"))
    logs: list[str] = []
    prefer = (body.get("prefer_workspace") or "").strip()
    workspace_id = prefer if prefer and prefer not in ("auto", "personal", "organization", "team") else None
    prefer_kind = "organization" if prefer == "team" else (prefer if prefer in ("personal", "organization") else "")
    try:
        with ProxyLease(spec, rotate_sid=rotate) as proxy_url:
            client = CodexAuthClient(proxy=proxy_url, log=logs.append)
            res = client.login(body.get("email", "").strip(), body.get("password", ""),
                               lambda: totp_now(body.get("totp_secret", "")),
                               workspace_id=workspace_id, prefer_kind=prefer_kind)
            egress_ip = client.egress_ip
    except AuthError as exc:
        return jsonify({"ok": False, "error": exc.to_dict(), "logs": logs}), 400
    except Exception as exc:  # noqa: BLE001
        return jsonify({"ok": False, "error": {"step": "proxy", "message": str(exc)}, "logs": logs}), 400
    return jsonify({"ok": True, "tokens": res.raw, "export": res.to_export(), "user": res.user, "logs": logs, "egress_ip": egress_ip})


@app.post("/api/refresh")
def api_refresh():
    body = request.get_json(silent=True) or {}
    spec = (body.get("proxy") or "auto").strip() or "auto"
    try:
        with ProxyLease(spec, rotate_sid=False) as proxy_url:
            data = refresh_tokens((body.get("refresh_token") or "").strip(), proxy=proxy_url)
    except AuthError as exc:
        return err(400, str(exc))
    except Exception as exc:  # noqa: BLE001
        return err(400, str(exc))
    return jsonify({"ok": True, "tokens": data})


# ------------------------------ proxy -------------------------------------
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


@app.get("/api/export")
def api_export():
    wanted = {int(x) for x in (request.args.get("ids") or "").split(",") if x.strip().isdigit()}
    out = []
    for a in db.list_accounts():
        if wanted and a["id"] not in wanted:
            continue
        if not a.get("access_token"):
            continue
        out.append(_export_for(a))
    resp = jsonify(out)
    resp.headers["Content-Disposition"] = 'attachment; filename="codex_tokens.json"'
    return resp


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, threaded=True, debug=False)
