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
        CREATE TABLE IF NOT EXISTS team_configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT '',
            owner_account_id INTEGER NOT NULL DEFAULT 0,
            token_override TEXT NOT NULL DEFAULT '',
            token_exp INTEGER NOT NULL DEFAULT 0,
            cookie TEXT NOT NULL DEFAULT '',
            workspace_id TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'standard-user',
            seat_type TEXT NOT NULL DEFAULT 'prolite',
            seat_ttl_seconds INTEGER NOT NULL DEFAULT 259200,
            auto_refill INTEGER NOT NULL DEFAULT 1,
            seat_limit INTEGER NOT NULL DEFAULT 8,
            ttl_from_accept INTEGER NOT NULL DEFAULT 1,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run_at INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS team_seats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_id INTEGER NOT NULL,
            email TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'queued',
            user_id TEXT NOT NULL DEFAULT '',
            invite_id TEXT NOT NULL DEFAULT '',
            schedule_invite_at INTEGER NOT NULL DEFAULT 0,
            invite_at INTEGER NOT NULL DEFAULT 0,
            kick_at INTEGER NOT NULL DEFAULT 0,
            kicked_at INTEGER NOT NULL DEFAULT 0,
            accepted_at INTEGER NOT NULL DEFAULT 0,
            note TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT 'manual',
            created_at INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS team_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_id INTEGER NOT NULL,
            ts INTEGER NOT NULL DEFAULT 0,
            action TEXT NOT NULL DEFAULT '',
            email TEXT NOT NULL DEFAULT '',
            message TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS proxy_bindings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            sid TEXT UNIQUE NOT NULL,
            proxy_id INTEGER NOT NULL DEFAULT 0,
            proxy_url TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL DEFAULT 0
        );
                CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS iq_tests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_id INTEGER NOT NULL,
            account_email TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            score INTEGER NOT NULL DEFAULT 0,
            grade TEXT NOT NULL DEFAULT '',
            detail TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS fp_tests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            config_id INTEGER NOT NULL,
            account_email TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            decision TEXT NOT NULL DEFAULT '',
            prediction TEXT NOT NULL DEFAULT '',
            probability REAL,
            detail TEXT NOT NULL DEFAULT '',
            duration_ms INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL DEFAULT 0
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
    if "health_status" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN health_status TEXT NOT NULL DEFAULT ''")
    if "health_checked_at" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN health_checked_at INTEGER NOT NULL DEFAULT 0")
    if "health_detail" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN health_detail TEXT NOT NULL DEFAULT ''")
    if "mail_client_id" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN mail_client_id TEXT NOT NULL DEFAULT ''")
    if "mail_refresh_token" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN mail_refresh_token TEXT NOT NULL DEFAULT ''")
    if "mail_pickup_url" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN mail_pickup_url TEXT NOT NULL DEFAULT ''")
    if "kind" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN kind TEXT NOT NULL DEFAULT ''")
    tcols = {r[1] for r in c.execute("PRAGMA table_info(team_configs)").fetchall()}
    for col, ddl in (
        ("token_exp", "ALTER TABLE team_configs ADD COLUMN token_exp INTEGER NOT NULL DEFAULT 0"),
        ("cookie", "ALTER TABLE team_configs ADD COLUMN cookie TEXT NOT NULL DEFAULT ''"),
        ("auto_pipeline", "ALTER TABLE team_configs ADD COLUMN auto_pipeline INTEGER NOT NULL DEFAULT 0"),
        ("proxy", "ALTER TABLE team_configs ADD COLUMN proxy TEXT NOT NULL DEFAULT ''"),
        ("sub2api_group_id", "ALTER TABLE team_configs ADD COLUMN sub2api_group_id INTEGER NOT NULL DEFAULT 0"),
        ("sub2api_group_name", "ALTER TABLE team_configs ADD COLUMN sub2api_group_name TEXT NOT NULL DEFAULT ''"),
        ("auto_push", "ALTER TABLE team_configs ADD COLUMN auto_push INTEGER NOT NULL DEFAULT 0"),
        ("sub2api_group_ids", "ALTER TABLE team_configs ADD COLUMN sub2api_group_ids TEXT NOT NULL DEFAULT ''"),
    ):
        if col not in tcols:
            c.execute(ddl)
    c.execute("UPDATE team_configs SET sub2api_group_ids = CAST(sub2api_group_id AS TEXT)"
              " WHERE sub2api_group_id != 0 AND sub2api_group_ids = ''")
    scols = {r[1] for r in c.execute("PRAGMA table_info(team_seats)").fetchall()}
    if "pipeline_status" not in scols:
        c.execute("ALTER TABLE team_seats ADD COLUMN pipeline_status TEXT NOT NULL DEFAULT ''")
    if "pipeline_msg" not in scols:
        c.execute("ALTER TABLE team_seats ADD COLUMN pipeline_msg TEXT NOT NULL DEFAULT ''")
    if "seat_type" not in scols:
        c.execute("ALTER TABLE team_seats ADD COLUMN seat_type TEXT NOT NULL DEFAULT ''")
    jcols = {r[1] for r in c.execute("PRAGMA table_info(jobs)").fetchall()}
    if "proxy_desc" not in jcols:
        c.execute("ALTER TABLE jobs ADD COLUMN proxy_desc TEXT NOT NULL DEFAULT ''")
    if "proxy_ip" not in jcols:
        c.execute("ALTER TABLE jobs ADD COLUMN proxy_ip TEXT NOT NULL DEFAULT ''")


# ---------------------------- 母号库（到期查询） ----------------------------
def _ensure_masters() -> None:
    with _lock:
        conn().execute(
            "CREATE TABLE IF NOT EXISTS masters("
            "id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "email TEXT NOT NULL DEFAULT '',"
            "token TEXT NOT NULL DEFAULT '',"
            "workspace_id TEXT NOT NULL DEFAULT '',"
            "plan TEXT NOT NULL DEFAULT '',"
            "expires_at TEXT NOT NULL DEFAULT '',"
            "renews_at TEXT NOT NULL DEFAULT '',"
            "cancels_at TEXT NOT NULL DEFAULT '',"
            "will_renew INTEGER NOT NULL DEFAULT 0,"
            "delinquent INTEGER NOT NULL DEFAULT 0,"
            "grace_end TEXT NOT NULL DEFAULT '',"
            "billing_period TEXT NOT NULL DEFAULT '',"
            "seats_in_use INTEGER,"
            "seats_entitled INTEGER,"
            "query_error TEXT NOT NULL DEFAULT '',"
            "queried_at INTEGER NOT NULL DEFAULT 0,"
            "added_at INTEGER NOT NULL DEFAULT 0,"
            "UNIQUE(token))"
        )
        conn().commit()


def master_add(token: str, email: str = "", workspace_id: str = "") -> tuple[bool, int]:
    """入库（按 token 去重）。返回 (是否新增, id)。"""
    _ensure_masters()
    with _lock:
        c = conn()
        row = c.execute("SELECT id FROM masters WHERE token=?", (token,)).fetchone()
        if row:
            if email:
                c.execute("UPDATE masters SET email=?, workspace_id=? WHERE id=?", (email, workspace_id, row["id"]))
                c.commit()
            return False, int(row["id"])
        cur = c.execute("INSERT INTO masters(email,token,workspace_id,added_at) VALUES(?,?,?,?)",
                        (email, token, workspace_id, now()))
        c.commit()
        return True, int(cur.lastrowid)


def master_list() -> list[dict[str, Any]]:
    """按到期时间升序（无数据/错误的在最后）。"""
    _ensure_masters()
    rows = [dict(r) for r in conn().execute("SELECT * FROM masters").fetchall()]
    def key(r):
        exp = r.get("expires_at") or ""
        if r.get("query_error") or not exp:
            return (1, "")
        return (0, exp)
    rows.sort(key=key)
    return rows


def master_update(mid: int, **fields: Any) -> None:
    if not fields:
        return
    cols = ",".join(f"{k}=?" for k in fields)
    with _lock:
        conn().execute(f"UPDATE masters SET {cols} WHERE id=?", [*fields.values(), mid])
        conn().commit()


def master_delete(mid: int) -> None:
    with _lock:
        conn().execute("DELETE FROM masters WHERE id=?", (mid,))
        conn().commit()


def now() -> int:
    return int(time.time())


# ---------------------------- settings ------------------------------------
def get_setting(key: str, default: str = "") -> str:
    with _lock:
        row = conn().execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return (row["value"] if row else default) or default


def set_setting(key: str, value: str) -> None:
    with _lock:
        conn().execute(
            "INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value or ""),
        )
        conn().commit()


def default_proxy() -> str:
    """全局默认动态代理 spec（空 = 未配置）。"""
    return get_setting("default_proxy", "").strip()


# ---------------------------- iq_tests ------------------------------------
def iq_save(config_id: int, res: dict[str, Any]) -> int:
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO iq_tests(config_id,account_email,model,score,grade,detail,duration_ms,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (config_id, res.get("account", ""), res.get("model", ""), int(res.get("score") or 0),
             res.get("grade", ""), json.dumps({"items": res.get("items") or [], "pelican": res.get("pelican") or {}}, ensure_ascii=False),
             int(res.get("duration_ms") or 0), now()),
        )
        c.commit()
        return int(cur.lastrowid)


def iq_latest(config_id: int) -> Optional[dict[str, Any]]:
    row = conn().execute(
        "SELECT * FROM iq_tests WHERE config_id=? ORDER BY id DESC LIMIT 1", (config_id,)).fetchone()
    if not row:
        return None
    out = dict(row)
    try:
        detail = json.loads(out.pop("detail") or "[]")
    except ValueError:
        detail = []
    if isinstance(detail, list):  # 旧格式：detail 直接是题目数组，无鹈鹕
        out["items"], out["pelican"] = detail, {}
    else:
        out["items"], out["pelican"] = detail.get("items") or [], detail.get("pelican") or {}
    return out


def iq_history(config_id: int, limit: int = 30) -> list[dict[str, Any]]:
    rows = conn().execute(
        "SELECT id,account_email,model,score,grade,duration_ms,created_at FROM iq_tests"
        " WHERE config_id=? ORDER BY id DESC LIMIT ?", (config_id, limit)).fetchall()
    return [dict(r) for r in rows]


def iq_since(config_id: int, since_ts: int) -> list[dict[str, Any]]:
    """批量检测增量查询：created_at >= since 的鹈鹕结果（含解析后的 detail），每账号只留最新一条。"""
    rows = conn().execute(
        "SELECT * FROM iq_tests WHERE config_id=? AND created_at>=? ORDER BY id", (config_id, since_ts)).fetchall()
    by_acc: dict[str, dict[str, Any]] = {}
    for row in rows:
        out = dict(row)
        try:
            detail = json.loads(out.pop("detail") or "{}")
        except ValueError:
            detail = {}
        if isinstance(detail, list):
            out["items"], out["pelican"] = detail, {}
        else:
            out["items"], out["pelican"] = detail.get("items") or [], detail.get("pelican") or {}
        by_acc[out["account_email"]] = out
    return list(by_acc.values())


def fp_since(config_id: int, since_ts: int) -> list[dict[str, Any]]:
    """批量检测增量查询：指纹结果（含 ranking/samples），每账号只留最新一条。"""
    rows = conn().execute(
        "SELECT * FROM fp_tests WHERE config_id=? AND created_at>=? ORDER BY id", (config_id, since_ts)).fetchall()
    by_acc: dict[str, dict[str, Any]] = {}
    for row in rows:
        out = dict(row)
        try:
            detail = json.loads(out.pop("detail") or "{}")
        except ValueError:
            detail = {}
        out["ranking"] = detail.get("ranking") or []
        out["samples"] = detail.get("samples") or []
        out["family_prediction"] = detail.get("family_prediction", "")
        by_acc[out["account_email"]] = out
    return list(by_acc.values())


# ---------------------------- fp_tests ------------------------------------
def fp_save(config_id: int, res: dict[str, Any]) -> int:
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO fp_tests(config_id,account_email,model,decision,prediction,probability,detail,duration_ms,created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (config_id, res.get("account", ""), res.get("model", ""), res.get("decision", ""),
             res.get("prediction", ""), res.get("probability"),
             json.dumps({"ranking": res.get("ranking") or [], "samples": res.get("samples") or [],
                         "family_prediction": res.get("family_prediction", "")}, ensure_ascii=False),
             int(res.get("duration_ms") or 0), now()),
        )
        c.commit()
        return int(cur.lastrowid)


def fp_latest(config_id: int) -> Optional[dict[str, Any]]:
    row = conn().execute(
        "SELECT * FROM fp_tests WHERE config_id=? ORDER BY id DESC LIMIT 1", (config_id,)).fetchone()
    if not row:
        return None
    out = dict(row)
    try:
        detail = json.loads(out.pop("detail") or "{}")
    except ValueError:
        detail = {}
    out["ranking"] = detail.get("ranking") or []
    out["samples"] = detail.get("samples") or []
    out["family_prediction"] = detail.get("family_prediction", "")
    return out


def fp_history(config_id: int, limit: int = 30) -> list[dict[str, Any]]:
    rows = conn().execute(
        "SELECT id,account_email,model,decision,prediction,probability,duration_ms,created_at FROM fp_tests"
        " WHERE config_id=? ORDER BY id DESC LIMIT ?", (config_id, limit)).fetchall()
    return [dict(r) for r in rows]


# ---------------------------- accounts ------------------------------------
ACCOUNT_FIELDS = [
    "email", "password", "totp_secret", "proxy", "rotate_sid", "prefer_workspace", "status", "error",
    "email_name", "plan_type", "chatgpt_account_id", "chatgpt_user_id", "organization_id",
    "access_token", "refresh_token", "id_token", "expires_at", "last_proxy_ip", "last_proxy_desc",
    "health_status", "health_checked_at", "health_detail", "kind",
    "mail_client_id", "mail_refresh_token", "mail_pickup_url",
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
        extra = {}
        if data.get("kind"):
            extra["kind"] = str(data["kind"])
        if data.get("mail_pickup_url"):
            extra["mail_pickup_url"] = str(data["mail_pickup_url"])
        if extra:
            cols = ",".join(f"{k}=?" for k in extra)
            c.execute(f"UPDATE accounts SET {cols} WHERE id=?", [*extra.values(), int(cur.lastrowid)])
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


# ------------------------------ team console ------------------------------
# 新建配置时从这些字段继承「上一个配置」的模板（分组勾选/自动化开关/席位参数）
_TEAM_INHERIT_FIELDS = (
    "sub2api_group_ids", "sub2api_group_id", "sub2api_group_name",
    "auto_push", "auto_pipeline", "auto_refill",
    "seat_type", "role", "seat_ttl_seconds", "ttl_from_accept", "seat_limit",
)


def team_template_config() -> dict[str, Any]:
    """模板配置：优先最新一个勾了分组的配置，否则最新配置。无则 {}。"""
    rows = team_list_configs()
    if not rows:
        return {}
    with_groups = [r for r in rows if (r.get("sub2api_group_ids") or "").strip()]
    pool = with_groups or rows
    return max(pool, key=lambda r: int(r.get("id") or 0))


def team_inherit_defaults(payload: dict[str, Any]) -> dict[str, Any]:
    """payload 里缺失/为空的可继承字段 → 用模板配置补齐。返回新 dict。"""
    tpl = team_template_config()
    if not tpl:
        return payload
    out = dict(payload)
    for f in _TEAM_INHERIT_FIELDS:
        cur = out.get(f)
        missing = f not in payload
        empty_str = isinstance(cur, str) and not cur.strip()
        if missing or empty_str:
            out[f] = tpl.get(f)
    return out


_TEAM_CONFIG_FIELDS = {
    "name", "owner_account_id", "token_override", "token_exp", "cookie", "workspace_id", "role",
    "seat_type", "seat_ttl_seconds", "auto_refill", "seat_limit", "ttl_from_accept", "enabled",
    "last_run_at", "last_error", "auto_pipeline", "auto_push", "proxy", "sub2api_group_id", "sub2api_group_name",
    "sub2api_group_ids",
}


def norm_group_ids(value: Any) -> str:
    """分组多选归一化为逗号分隔字符串。接受 list/int/str。"""
    if isinstance(value, (list, tuple)):
        parts = [str(int(x)) for x in value if str(x).strip().lstrip("-").isdigit() and int(x) > 0]
    else:
        parts = [p.strip() for p in str(value or "").split(",") if p.strip().isdigit() and int(p.strip()) > 0]
    seen: list[str] = []
    for x in parts:
        if x not in seen:
            seen.append(x)
    return ",".join(seen)


def team_add_config(data: dict[str, Any]) -> int:
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO team_configs(name,owner_account_id,token_override,token_exp,cookie,workspace_id,role,seat_type,"
            "seat_ttl_seconds,auto_refill,seat_limit,ttl_from_accept,enabled,proxy,sub2api_group_id,sub2api_group_name,sub2api_group_ids,created_at,updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                (data.get("name") or "").strip(),
                int(data.get("owner_account_id") or 0),
                (data.get("token_override") or "").strip(),
                int(data.get("token_exp") or 0),
                (data.get("cookie") or "").strip(),
                (data.get("workspace_id") or "").strip(),
                (data.get("role") or "standard-user").strip(),
                (data.get("seat_type") or "prolite").strip(),
                int(data.get("seat_ttl_seconds") or 259200),
                1 if data.get("auto_refill", True) else 0,
                int(data.get("seat_limit") or 8),
                1 if data.get("ttl_from_accept", True) else 0,
                1 if data.get("enabled", True) else 0,
                (data.get("proxy") or "").strip(),
                int(data.get("sub2api_group_id") or 0),
                (data.get("sub2api_group_name") or "").strip(),
                norm_group_ids(data.get("sub2api_group_ids") or data.get("sub2api_group_id") or ""),
                now(), now(),
            ),
        )
        c.commit()
        return int(cur.lastrowid)


def team_update_config(config_id: int, **fields: Any) -> None:
    fields = {k: v for k, v in fields.items() if k in _TEAM_CONFIG_FIELDS}
    if not fields:
        return
    fields["updated_at"] = now()
    cols = ",".join(f"{k}=?" for k in fields)
    with _lock:
        c = conn()
        c.execute(f"UPDATE team_configs SET {cols} WHERE id=?", [*fields.values(), config_id])
        c.commit()


def team_list_configs() -> list[dict[str, Any]]:
    c = conn()
    return [dict(r) for r in c.execute("SELECT * FROM team_configs ORDER BY id").fetchall()]


def team_seat_config_map() -> dict[str, dict[str, Any]]:
    """email(lower) -> 在役席位归属 {config_id, config_name, owner_account_id}"""
    c = conn()
    rows = c.execute(
        "SELECT s.email AS email, s.config_id AS config_id, cfg.name AS config_name,"
        " cfg.owner_account_id AS owner_account_id"
        " FROM team_seats s JOIN team_configs cfg ON cfg.id = s.config_id"
        " WHERE s.kicked_at = 0"
    ).fetchall()
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        em = (r["email"] or "").lower()
        if em and em not in out:
            out[em] = {"config_id": r["config_id"], "config_name": r["config_name"],
                       "owner_account_id": r["owner_account_id"]}
    return out


def team_get_config(config_id: int) -> Optional[dict[str, Any]]:
    c = conn()
    row = c.execute("SELECT * FROM team_configs WHERE id=?", (config_id,)).fetchone()
    return dict(row) if row else None


def team_delete_config(config_id: int) -> None:
    with _lock:
        c = conn()
        c.execute("DELETE FROM team_seats WHERE config_id=?", (config_id,))
        c.execute("DELETE FROM team_logs WHERE config_id=?", (config_id,))
        c.execute("DELETE FROM team_configs WHERE id=?", (config_id,))
        c.commit()


_TEAM_SEAT_FIELDS = {
    "email", "status", "user_id", "invite_id", "schedule_invite_at", "invite_at",
    "kick_at", "kicked_at", "accepted_at", "note", "source", "pipeline_status", "pipeline_msg",
    "seat_type",
}


def team_add_seat(config_id: int, data: dict[str, Any]) -> int:
    with _lock:
        c = conn()
        cur = c.execute(
            "INSERT INTO team_seats(config_id,email,status,user_id,invite_id,schedule_invite_at,invite_at,"
            "kick_at,kicked_at,accepted_at,note,source,seat_type,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                config_id, (data.get("email") or "").strip().lower(),
                data.get("status") or "queued", data.get("user_id") or "", data.get("invite_id") or "",
                int(data.get("schedule_invite_at") or 0), int(data.get("invite_at") or 0),
                int(data.get("kick_at") or 0), int(data.get("kicked_at") or 0), int(data.get("accepted_at") or 0),
                data.get("note") or "", data.get("source") or "manual", data.get("seat_type") or "", now(), now(),
            ),
        )
        c.commit()
        return int(cur.lastrowid)


def team_update_seat(seat_id: int, **fields: Any) -> None:
    fields = {k: v for k, v in fields.items() if k in _TEAM_SEAT_FIELDS}
    if not fields:
        return
    fields["updated_at"] = now()
    cols = ",".join(f"{k}=?" for k in fields)
    with _lock:
        c = conn()
        c.execute(f"UPDATE team_seats SET {cols} WHERE id=?", [*fields.values(), seat_id])
        c.commit()


def team_list_seats(config_id: int) -> list[dict[str, Any]]:
    c = conn()
    return [dict(r) for r in c.execute(
        "SELECT * FROM team_seats WHERE config_id=? ORDER BY CASE status WHEN 'queued' THEN 2 WHEN 'invited' THEN 0 "
        "WHEN 'active' THEN 1 ELSE 3 END, id", (config_id,)).fetchall()]


def team_get_seat(seat_id: int) -> Optional[dict[str, Any]]:
    c = conn()
    row = c.execute("SELECT * FROM team_seats WHERE id=?", (seat_id,)).fetchone()
    return dict(row) if row else None


def team_delete_seat(seat_id: int) -> None:
    with _lock:
        c = conn()
        c.execute("DELETE FROM team_seats WHERE id=?", (seat_id,))
        c.commit()


def team_find_seat(config_id: int, email: str) -> Optional[dict[str, Any]]:
    c = conn()
    row = c.execute(
        "SELECT * FROM team_seats WHERE config_id=? AND lower(email)=? ORDER BY id DESC LIMIT 1",
        (config_id, email.strip().lower()),
    ).fetchone()
    return dict(row) if row else None


def team_log(config_id: int, action: str, email: str, message: str) -> None:
    with _lock:
        c = conn()
        c.execute("INSERT INTO team_logs(config_id,ts,action,email,message) VALUES(?,?,?,?,?)",
                  (config_id, now(), action, email, message))
        c.commit()


REVIVE_ACTIONS = ("pipeline", "pipeline_failed", "pipeline_retry", "sub2api_push", "revive")


def team_logs(config_id: int, limit: int = 500, full: bool = False) -> list[dict[str, Any]]:
    c = conn()
    q = "SELECT * FROM team_logs WHERE config_id=?"
    args: list[Any] = [config_id]
    if not full:
        q += " AND action NOT IN (%s)" % ",".join("?" * len(REVIVE_ACTIONS))
        args += list(REVIVE_ACTIONS)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    return [dict(r) for r in c.execute(q, args).fetchall()]


def revive_logs(limit: int = 400) -> list[dict[str, Any]]:
    """跨配置的授权/推送/复活类日志, 附配置名。"""
    c = conn()
    q = ("SELECT l.*, COALESCE(cfg.name,'') AS cfg_name FROM team_logs l "
         "LEFT JOIN team_configs cfg ON cfg.id=l.config_id "
         "WHERE l.action IN (%s) ORDER BY l.id DESC LIMIT ?" % ",".join("?" * len(REVIVE_ACTIONS)))
    return [dict(r) for r in c.execute(q, (*REVIVE_ACTIONS, limit)).fetchall()]


def team_clear_logs(config_id: int) -> None:
    with _lock:
        c = conn()
        c.execute("DELETE FROM team_logs WHERE config_id=?", (config_id,))
        c.commit()

# ── 代理绑定（一一对应，sid 绝不重用） ─────────────────────────
def proxy_binding_get(email: str) -> dict | None:
    row = conn().execute("SELECT * FROM proxy_bindings WHERE email=?", ((email or "").strip().lower(),)).fetchone()
    return dict(row) if row else None


def proxy_binding_sid_used(sid: str) -> bool:
    return conn().execute("SELECT 1 FROM proxy_bindings WHERE sid=?", (sid,)).fetchone() is not None


def proxy_binding_upsert(email: str, sid: str, proxy_id: int, proxy_url: str) -> None:
    email = (email or "").strip().lower()
    conn().execute(
        "INSERT INTO proxy_bindings(email, sid, proxy_id, proxy_url, created_at) VALUES(?,?,?,?,?)"
        " ON CONFLICT(email) DO UPDATE SET sid=excluded.sid, proxy_id=excluded.proxy_id, proxy_url=excluded.proxy_url",
        (email, sid, int(proxy_id or 0), proxy_url or "", int(time.time())))
    conn().commit()


def proxy_binding_set_proxy_id(email: str, proxy_id: int) -> None:
    conn().execute("UPDATE proxy_bindings SET proxy_id=? WHERE email=?", (int(proxy_id), (email or "").strip().lower()))
    conn().commit()


def proxy_binding_count() -> int:
    return int(conn().execute("SELECT COUNT(*) FROM proxy_bindings").fetchone()[0])


def proxy_binding_list(limit: int = 500) -> list:
    rows = conn().execute("SELECT * FROM proxy_bindings ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
    return [dict(r) for r in rows]

