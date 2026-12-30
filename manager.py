"""授权任务执行器：线程池 + 实时日志。"""
from __future__ import annotations

import base64
import json
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Optional

import db
from codex_client import AuthError, CodexAuthClient, extract_user_info, refresh_tokens
from proxy_chain import ProxyLease, get_local_proxy, resolve_account_spec, test_proxy

try:
    import pyotp
except Exception:  # pragma: no cover
    pyotp = None  # type: ignore


def totp_now(secret: str) -> str:
    """支持 2FA secret（base32）或 otpauth:// URI；也支持 6 位当前验证码直接填写。"""
    s = (secret or "").strip()
    if not s:
        raise AuthError("未配置 2FA secret", step="mfa")
    if "otpauth://" in s:
        from urllib.parse import parse_qs, unquote, urlparse
        q = parse_qs(urlparse(s).query)
        s = unquote((q.get("secret") or [""])[0])
    s = s.replace(" ", "").upper()
    if s.isdigit() and len(s) in (6, 8):
        return s
    if pyotp is None:
        raise AuthError("缺少 pyotp 依赖: pip install pyotp", step="mfa")
    return pyotp.TOTP(s).now()


def _b64url_decode(seg: str) -> dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def jwt_payload(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    try:
        return _b64url_decode(parts[1])
    except Exception:  # noqa: BLE001
        return {}


class JobManager:
    def __init__(self, max_workers: int = 8):
        self.executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="auth")
        self._logs: dict[int, list[str]] = {}
        self._lock = threading.Lock()
        self._running: set[int] = set()

    # ---- log helpers ----
    def _log(self, job_id: int, msg: str) -> None:
        line = f"[{time.strftime('%H:%M:%S')}] {msg}"
        with self._lock:
            self._logs.setdefault(job_id, []).append(line)
            lines = list(self._logs[job_id])
        db.update_job(job_id, logs=lines, message=msg)

    def test_proxy(self, spec: str, rotate_sid: bool = False) -> dict[str, Any]:
        return test_proxy(spec, rotate_sid=rotate_sid)

    def get_live_logs(self, job_id: int) -> list[str]:
        with self._lock:
            return list(self._logs.get(job_id, []))

    # ---- submit ----
    def submit(self, account_id: int) -> int:
        acc = db.get_account(account_id)
        if not acc:
            raise ValueError("账号不存在")
        job_id = db.create_job(account_id, acc["email"])
        self._log(job_id, f"任务 #{job_id} 已创建: {acc['email']}")
        self.executor.submit(self._run, job_id, account_id)
        return job_id

    def submit_many(self, account_ids: list[int]) -> list[int]:
        return [self.submit(i) for i in account_ids]

    # ---- worker ----
    def _run(self, job_id: int, account_id: int) -> None:
        acc = db.get_account(account_id)
        if not acc:
            db.update_job(job_id, status="failed", message="账号不存在", finished_at=db.now())
            return
        with self._lock:
            self._running.add(account_id)
        db.update_job(job_id, status="running", started_at=db.now())
        db.update_account(account_id, status="running", error="")
        try:
            result = self._authorize(job_id, acc)
            tokens = result.to_export()
            db.update_job(
                job_id, status="success", message="授权成功",
                tokens_json=json.dumps({"tokens": result.raw, "export": tokens}, ensure_ascii=False),
                finished_at=db.now(),
            )
            self._log(job_id, "✅ 授权成功")
        except AuthError as exc:
            db.update_account(account_id, status="failed", error=f"{exc.step}: {exc}")
            db.update_job(job_id, status="failed", message=f"{exc.step}: {exc}", finished_at=db.now())
            self._log(job_id, f"❌ 失败 [{exc.step}] {exc}")
        except Exception as exc:  # noqa: BLE001
            tb = traceback.format_exc(limit=3)
            db.update_account(account_id, status="failed", error=str(exc))
            db.update_job(job_id, status="failed", message=str(exc), finished_at=db.now())
            self._log(job_id, f"❌ 异常: {exc}\n{tb}")
        finally:
            with self._lock:
                self._running.discard(account_id)

    def _authorize(self, job_id: int, acc: dict[str, Any]):
        prefer = acc.get("prefer_workspace") or ""
        workspace_id: Optional[str] = None
        prefer_kind = ""
        if prefer and prefer not in ("auto", "personal", "organization", "team"):
            workspace_id = prefer
        elif prefer in ("personal", "organization", "team"):
            prefer_kind = "organization" if prefer == "team" else prefer

        try:
            spec, _ = resolve_account_spec(acc.get("proxy") or "", acc["email"], db.default_proxy())
        except RuntimeError as exc:
            db.update_job(job_id, status="failed", message=str(exc), finished_at=int(time.time()))
            db.update_account(acc["id"], status="failed", error=str(exc))
            return
        rotate = bool(acc.get("rotate_sid"))
        self._log(job_id, f"开始授权 {acc['email']} (代理={spec[:60]}{' +轮换sid' if rotate else ''})")
        with ProxyLease(spec, rotate_sid=rotate, strict=True) as proxy_url:
            lease_desc = ""
            try:
                from proxy_chain import parse_proxy
                up = parse_proxy(spec) if spec.lower() not in ("auto", "local", "direct", "none") else None
                lease_desc = f"upstream={up.host}:{up.port} " if up else ""
                lease_desc += f"relay={proxy_url}"
            except Exception:  # noqa: BLE001
                lease_desc = str(proxy_url)
            self._log(job_id, f"代理链路: {lease_desc}")
            client = CodexAuthClient(proxy=proxy_url, log=lambda m: self._log(job_id, m))
            try:
                import mail_provider
                res = client.login(
                    acc["email"], acc["password"],
                    lambda: totp_now(acc["totp_secret"]),
                    workspace_id=workspace_id, prefer_kind=prefer_kind,
                    email_code_provider=lambda: mail_provider.wait_for_code_smart(
                        acc, log=lambda m: self._log(job_id, m)),
                )
            except Exception as exc:
                db.update_job(job_id, proxy_desc=lease_desc)
                raise
            u = res.user
            exp = u.get("exp") or (int(time.time()) + res.expires_in)
            ip = client.egress_ip
            db.update_account(
                acc["id"], status="success", error="",
                email_name=u.get("name", ""), plan_type=u.get("plan_type", ""),
                chatgpt_account_id=u.get("chatgpt_account_id", ""),
                chatgpt_user_id=u.get("chatgpt_user_id", ""),
                organization_id=u.get("organization_id", ""),
                access_token=res.access_token, refresh_token=res.refresh_token,
                id_token=res.id_token, expires_at=int(exp),
                last_proxy_ip=ip, last_proxy_desc=lease_desc,
            )
            db.update_job(job_id, proxy_desc=lease_desc, proxy_ip=ip)
            try:
                import sub2api
                if sub2api.auto_push_allowed(acc["email"]):
                    sub2api.push_account(acc["email"], reason="重新授权成功")
            except Exception:  # noqa: BLE001
                pass
            try:
                fresh = db.get_account(acc["id"]) or {}
                if (fresh.get("kind") or "") == "master":
                    import masterauto
                    masterauto.post_login_setup(fresh, log=lambda m: self._log(job_id, m))
            except Exception as exc:  # noqa: BLE001
                self._log(job_id, f"母号建配置异常: {str(exc)[:80]}")
            return res

    # ---- refresh ----
    def refresh(self, account_id: int) -> dict[str, Any]:
        acc = db.get_account(account_id)
        if not acc:
            raise ValueError("账号不存在")
        if not acc.get("refresh_token"):
            raise AuthError("该账号没有 refresh_token", step="refresh")
        spec, _ = resolve_account_spec(acc.get("proxy") or "", acc["email"], db.default_proxy())
        with ProxyLease(spec, rotate_sid=False, strict=True) as proxy_url:
            data = refresh_tokens(acc["refresh_token"], proxy=proxy_url)
        access = data.get("access_token", acc["access_token"])
        refresh = data.get("refresh_token") or acc["refresh_token"]
        idt = data.get("id_token") or acc["id_token"]
        exp = extract_user_info(idt, access).get("exp") or (int(time.time()) + int(data.get("expires_in", 0) or 0))
        db.update_account(account_id, access_token=access, refresh_token=refresh, id_token=idt,
                          expires_at=int(exp), status="success", error="")
        try:
            import sub2api
            if sub2api.auto_push_allowed(acc["email"]):
                sub2api.push_account(acc["email"], reason="token 刷新")
        except Exception:  # noqa: BLE001
            pass
        return data
