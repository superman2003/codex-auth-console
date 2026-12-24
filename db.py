"""SQLite 存储：账号、授权任务、token。"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Optional

DB_PATH = Path(__file__).resolve().parent / "data" / "codex_auth.db"

_lock = threading.Lock()
_conn: Optional[sqlite3.Connection] = None


def conn() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _init(_conn)
    return _conn


def _init(c: sqlite3.Connection) -> None:
    c.executescript(
        """
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            password TEXT NOT NULL DEFAULT '',
            totp_secret TEXT NOT NULL DEFAULT '',
            proxy TEXT NOT NULL DEFAULT '',             -- 空/auto=本地自动检测 / direct / host:port:user:pass / http://...
            rotate_sid INTEGER NOT NULL DEFAULT 0,       -- 1=每次授权随机替换上游 username 里的 sid-xxxx（新会话/IP）
            prefer_workspace TEXT NOT NULL DEFAULT '',   -- 空=自动(优先 team) / team / personal / 具体 workspace_id
            status TEXT NOT NULL DEFAULT 'pending',       -- pending / running / success / failed
            error TEXT NOT NULL DEFAULT '',
            email_name TEXT NOT NULL DEFAULT '',
            plan_type TEXT NOT NULL DEFAULT '',
            chatgpt_account_id TEXT NOT NULL DEFAULT '',
            chatgpt_user_id TEXT NOT NULL DEFAULT '',
            organization_id TEXT NOT NULL DEFAULT '',
            access_token TEXT NOT NULL DEFAULT '',
            refresh_token TEXT NOT NULL DEFAULT '',
            id_token TEXT NOT NULL DEFAULT '',
            expires_at INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER NOT NULL,
            email TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'queued',   -- queued / running / success / failed
            message TEXT NOT NULL DEFAULT '',
            logs TEXT NOT NULL DEFAULT '[]',
            tokens_json TEXT NOT NULL DEFAULT '',
            started_at INTEGER NOT NULL DEFAULT 0,
            finished_at INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        """
    )
    _migrate(c)
    c.commit()


def _migrate(c: sqlite3.Connection) -> None:
    cols = {r[1] for r in c.execute("PRAGMA table_info(accounts)").fetchall()}
    if "rotate_sid" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN rotate_sid INTEGER NOT NULL DEFAULT 0")
    if "last_proxy_ip" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN last_proxy_ip TEXT NOT NULL DEFAULT ''")
    if "last_proxy_desc" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN last_proxy_desc TEXT NOT NULL DEFAULT ''")
    jcols = {r[1] for r in c.execute("PRAGMA table_info(jobs)").fetchall()}
    if "proxy_desc" not in jcols:
        c.execute("ALTER TABLE jobs ADD COLUMN proxy_desc TEXT NOT NULL DEFAULT ''")
    if "proxy_ip" not in jcols:
        c.execute("ALTER TABLE jobs ADD COLUMN proxy_ip TEXT NOT NULL DEFAULT ''")


def now() -> int:
    return int(time.time())


# ---------------------------- accounts ------------------------------------
ACCOUNT_FIELDS = [
    "email", "password", "totp_secret", "proxy", "rotate_sid", "prefer_workspace", "status", "error",
    "email_name", "plan_type", "chatgpt_account_id", "chatgpt_user_id", "organization_id",
    "access_token", "refresh_token", "id_token", "expires_at", "last_proxy_ip", "last_proxy_desc",
]


def add_account(data: dict[str, Any]) -> int:
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO accounts(email,password,totp_secret,proxy,rotate_sid,prefer_workspace,status,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (
                data.get("email", "").strip(), data.get("password", ""),
                data.get("totp_secret", "").strip().replace(" ", ""), (data.get("proxy") or "").strip(),
                1 if data.get("rotate_sid") else 0,
                data.get("prefer_workspace", "").strip() or "auto", "pending", now(), now(),
            ),
        )
        c.commit()
        return int(cur.lastrowid)


def update_account(account_id: int, **fields: Any) -> None:
    fields = {k: v for k, v in fields.items() if k in ACCOUNT_FIELDS}
    if not fields:
        return
    fields["updated_at"] = now()
    cols = ",".join(f"{k}=?" for k in fields)
    with _lock:
        c = conn()
        c.execute(f"UPDATE accounts SET {cols} WHERE id=?", [*fields.values(), account_id])
        c.commit()


def get_account(account_id: int) -> Optional[dict[str, Any]]:
    c = conn()
    row = c.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
    return dict(row) if row else None


def list_accounts() -> list[dict[str, Any]]:
    c = conn()
    return [dict(r) for r in c.execute("SELECT * FROM accounts ORDER BY id DESC").fetchall()]


def delete_account(account_id: int) -> None:
    with _lock:
        c = conn()
        c.execute("DELETE FROM accounts WHERE id=?", (account_id,))
        c.commit()


def find_account_by_email(email: str) -> Optional[dict[str, Any]]:
    c = conn()
    row = c.execute("SELECT * FROM accounts WHERE email=? ORDER BY id DESC LIMIT 1", (email,)).fetchone()
    return dict(row) if row else None


# ------------------------------- jobs --------------------------------------
def create_job(account_id: int, email: str) -> int:
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO jobs(account_id,email,status,created_at) VALUES(?,?,?,?)",
            (account_id, email, "queued", now()),
        )
        c.commit()
        return int(cur.lastrowid)


def update_job(job_id: int, **fields: Any) -> None:
    allowed = {"status", "message", "logs", "tokens_json", "started_at", "finished_at", "proxy_desc", "proxy_ip"}
    fields = {k: v for k, v in fields.items() if k in allowed}
    if "logs" in fields and not isinstance(fields["logs"], str):
        fields["logs"] = json.dumps(fields["logs"], ensure_ascii=False)
    if not fields:
        return
    cols = ",".join(f"{k}=?" for k in fields)
    with _lock:
        c = conn()
        c.execute(f"UPDATE jobs SET {cols} WHERE id=?", [*fields.values(), job_id])
        c.commit()


def get_job(job_id: int) -> Optional[dict[str, Any]]:
    c = conn()
    row = c.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["logs"] = json.loads(d.get("logs") or "[]")
    return d


def list_jobs(limit: int = 100) -> list[dict[str, Any]]:
    c = conn()
    rows = c.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["logs"] = json.loads(d.get("logs") or "[]")
        out.append(d)
    return out
