"""邀请后自动 pipeline：登录子号 → 接受团队邀请 → 选团队空间重新授权 → 出 sub2api token。

流程（协议证据）：
  1. 母号邀请（team.py 已有）
  2. 子号 OAuth 登录（个人空间）→ 拿到 access_token
  3. POST /backend-api/accounts/{ws}/invites/accept（子号 token，空 body）→ 接受邀请入团
     —— 参考 akihitohyh/chatgpt-register-sub2api workspace/joiner.py
  4. 子号再次 OAuth 登录，workspace/select 选团队空间 → 团队 scope 的 AT/RT
     —— 参照 chatgpt-register-sub2api login-team：token 在签发时绑定 workspace，必须重登
  5. token 写入账号行（导出页即可拿 sub2api ImportCodexSession JSON）
"""
from __future__ import annotations

import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Optional

import db
import health
from codex_client import AuthError, CodexAuthClient
from manager import totp_now
from proxy_chain import ProxyLease, resolve_account_spec

_executor = ThreadPoolExecutor(max_workers=6, thread_name_prefix="pipeline")
_running: dict[str, float] = {}  # key -> 入队ts; 超过TTL视为线程僵死, 允许重触发
_lock = threading.Lock()
_RUNNING_TTL = 900.0  # pipeline 正常全程几分钟, 15分钟还没结束=网络僵死


def _lock_fresh(key: str) -> bool:
    """锁是否新鲜(真在跑)。陈旧锁自动收割。"""
    ts = _running.get(key)
    if ts is None:
        return False
    if time.time() - ts > _RUNNING_TTL:
        _running.pop(key, None)
        return False
    return True

LogFn = Callable[[str], None]


def _seat_log(cfg_id: int, email: str) -> LogFn:
    def log(msg: str) -> None:
        db.team_log(cfg_id, "pipeline", email, msg)
    return log


def _update_seat(cfg_id: int, email: str, status: str, msg: str = "") -> None:
    seat = db.team_find_seat(cfg_id, email)
    if seat:
        db.team_update_seat(seat["id"], pipeline_status=status, pipeline_msg=msg[:300])


PUSH_PENDING_KEY = "push_pending_v1"


def mark_push_pending(email: str, cfg_id: int, err: object = "") -> None:
    """pipeline 末步推池失败 → 挂进持久化补推队列。
    看门狗每分钟扫: 退避重试(1m递增封顶10m)最多20次, 席位下车自动弃疗。"""
    try:
        import json as _json
        raw = _json.loads(db.get_setting(PUSH_PENDING_KEY, "{}") or "{}")
        email = (email or "").strip().lower()
        ent = raw.get(email) or {}
        if "t0" not in ent:
            ent["t0"] = int(time.time())
        ent.update({"cfg": int(cfg_id), "err": str(err)[:150], "next": 0, "n": int(ent.get("n") or 0)})
        raw[email] = ent
        db.set_setting(PUSH_PENDING_KEY, _json.dumps(raw, separators=(",", ":")))
    except Exception:  # noqa: BLE001
        pass


def find_login_account(email: str) -> Optional[dict[str, Any]]:
    target = email.strip().lower()
    for acc in db.list_accounts():
        if (acc.get("email") or "").lower() == target:
            return acc
    return None


def run_pipeline(cfg: dict[str, Any], email: str) -> dict[str, Any]:
    """同步执行 pipeline（调用方负责放后台线程）。返回结果摘要。"""
    cfg_id = int(cfg["id"])
    ws = (cfg.get("workspace_id") or "").strip()
    email = email.strip().lower()
    log = _seat_log(cfg_id, email)
    if not ws:
        raise PipelineError("配置没有 workspace_id")
    acc = find_login_account(email)
    if not acc:
        _update_seat(cfg_id, email, "failed", "账号未导入控制台（需要密码+2FA）")
        log("失败：账号未导入控制台，无法自动登录")
        raise PipelineError("账号未导入控制台（需要密码+2FA）")
    if not acc.get("password") or not acc.get("totp_secret"):
        _update_seat(cfg_id, email, "failed", "账号缺少密码或 2FA")
        log("失败：账号缺少密码或 2FA secret")
        raise PipelineError("账号缺少密码或 2FA secret")

    spec, _ = resolve_account_spec(acc.get("proxy") or "", acc["email"], db.default_proxy())
    rotate = bool(acc.get("rotate_sid"))
    _update_seat(cfg_id, email, "running", "登录中（第 1 次：个人空间）")
    log(f"开始 pipeline：{email} →  workspace {ws[:8]}... (代理 {spec[:40]})")

    with ProxyLease(spec, rotate_sid=rotate, strict=True) as proxy_url:
        import mail_provider

        def login_once(workspace_id: Optional[str], tag: str):
            client = CodexAuthClient(proxy=proxy_url, log=lambda m: log(f"{tag} {m}"))
            res = client.login(
                acc["email"], acc["password"],
                lambda: totp_now(acc["totp_secret"]),
                workspace_id=workspace_id,
                email_code_provider=lambda: mail_provider.wait_for_code_smart(
                    acc, log=lambda m: log(f"{tag} {m}")),
            )
            return res

        # 1) 第一次登录（个人空间）拿 token 用于接受邀请
        log("[1/4] 登录（个人空间）…")
        res1 = login_once(None, "[L1]")
        tok1 = res1.access_token
        log("[1/4] 登录成功，拿到个人 token")
        _update_seat(cfg_id, email, "running", "接受邀请中")

        # 2) 接受邀请
        log("[2/4] 接受团队邀请…")
        try:
            health.accept_invite(tok1, ws, proxy=proxy_url)
            log("[2/4] 邀请已接受")
        except health.HealthError as exc:
            # 已是成员时接受可能报错 —— 容忍继续（第 3 步会验证）
            log(f"[2/4] 接受返回：{exc}（继续，可能已是成员）")
        time.sleep(2)  # 等 membership 生效

        # 3) 第二次登录，强制选团队 workspace
        log("[3/4] 重新登录（选团队空间）…")
        _update_seat(cfg_id, email, "running", "登录中（第 2 次：团队空间）")
        res2 = login_once(ws, "[L2]")

        # 4) 存 token
        u = res2.user
        exp = u.get("exp") or (int(time.time()) + res2.expires_in)
        ws_now = u.get("chatgpt_account_id") or ""
        db.update_account(
            acc["id"], status="success", error="",
            email_name=u.get("name", ""), plan_type=u.get("plan_type", ""),
            chatgpt_account_id=ws_now,
            chatgpt_user_id=u.get("chatgpt_user_id", ""),
            organization_id=u.get("organization_id", ""),
            access_token=res2.access_token, refresh_token=res2.refresh_token,
            id_token=res2.id_token, expires_at=int(exp),
        )
        in_team = (ws_now == ws)
        msg = f"团队 token 已写入（plan={u.get('plan_type') or '-'}）" if in_team else f"警告：签发的 token 不属于目标空间（{ws_now[:8]}）"
        log(f"[4/4] {msg}")
        _update_seat(cfg_id, email, "success" if in_team else "failed", msg)
        if in_team:
            # TTL 从拿到 token 起算：买家可用时长以 token 到手为准
            ttl = int(cfg.get("seat_ttl_seconds") or 0)
            if ttl > 0:
                seat = db.team_find_seat(cfg_id, email)
                if seat:
                    kick = int(time.time()) + ttl
                    db.team_update_seat(seat["id"], kick_at=kick)
                    log(f"[4/4] 席位计时启动：{ttl/3600:.1f} 小时后到期")
        if in_team:
            if not cfg.get("auto_push"):
                log("[4/4] token 已就绪（自动推送关闭，未推送 sub2api —— 可手动推送）")
            else:
                try:
                    import sub2api
                    r = sub2api.push_account(email, reason="pipeline 完成")
                    if r:
                        log("[4/4] 已推送到 sub2api 分组")
                    else:
                        log("[4/4] sub2api 推送未生效（无分组配置或无 token）—— 不挂补推，请检查配置")
                except Exception as exc:  # noqa: BLE001
                    log(f"[4/4] sub2api 推送失败：{exc}（已挂自动补推队列）")
                    mark_push_pending(email, cfg_id, exc)
        return {"ok": in_team, "email": email, "plan_type": u.get("plan_type", ""), "workspace_id": ws_now}


class PipelineError(Exception):
    pass


def trigger(cfg: dict[str, Any], email: str) -> bool:
    """后台异步触发 pipeline（按 email 去重）。返回是否成功入队。"""
    key = f"{cfg['id']}:{email.strip().lower()}"
    with _lock:
        if _lock_fresh(key):
            return False
        _running[key] = time.time()

    def work() -> None:
        try:
            run_pipeline(cfg, email)
        except (PipelineError, AuthError) as exc:
            _update_seat(int(cfg["id"]), email, "failed", str(exc))
            db.team_log(int(cfg["id"]), "pipeline_failed", email, str(exc)[:300])
        except Exception as exc:  # noqa: BLE001
            tb = traceback.format_exc(limit=2)
            _update_seat(int(cfg["id"]), email, "failed", f"异常: {exc}")
            db.team_log(int(cfg["id"]), "pipeline_failed", email, f"异常: {exc} {tb}"[:300])
        finally:
            with _lock:
                _running.pop(key, None)

    _executor.submit(work)
    return True


def is_running(cfg_id: int, email: str) -> bool:
    with _lock:
        return _lock_fresh(f"{cfg_id}:{email.strip().lower()}")
