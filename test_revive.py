"""401 复活机制独立测试器 —— 不污染生产配置的端到端验证。

用法: python test_revive.py <email1> [email2 ...]

流程（全部走真实代码路径）:
  1. 建一次性测试配置（enabled=0 调度不跑，挂测试分组55）+ 插入 active 席位过闸门
  2. sub2api 里把目标账号翻成 error（模拟 401 死号）
  3. HTTP 驱动控制台跑守望循环（重授权在控制台进程内执行，无跨线程问题）
  4. 盯重授权任务到终态 → 再跑一轮触发推回
  5. 验证三连: status=active / schedulable=true / 凭证指纹已更新
  6. 清理测试配置和席位，还原现场

退出码 0 = 全过，1 = 有失败。
"""

import json
import sys
import time
import urllib.request

sys.path.insert(0, ".")
import db  # noqa: E402
import sub2api  # noqa: E402

CONSOLE = "http://127.0.0.1:8787"
TEST_GROUP = 55


def log(*a):
    print(time.strftime("[%H:%M:%S]"), *a, flush=True)


def http(path, method="GET", body=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(CONSOLE + path, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=timeout))


def s2_get(email):
    s = sub2api._session()
    r = s.get(f"{sub2api._base()}/api/v1/admin/accounts", headers=sub2api._headers(),
              params={"search": email}, timeout=20)
    items = (r.json().get("data") or {}).get("items") or r.json().get("items") or []
    return next((a for a in items if (a.get("name") or "").lower() == email.lower()), None)


def s2_put(aid, body):
    s = sub2api._session()
    return s.put(f"{sub2api._base()}/api/v1/admin/accounts/{aid}",
                 headers=sub2api._headers(), json=body, timeout=20)


def fp(acc):
    return (acc.get("credentials") or {}).get("expires_at") or ""


def main() -> int:
    emails = [e.strip().lower() for e in sys.argv[1:] if "@" in e]
    if not emails:
        print("用法: python test_revive.py <email1> [email2 ...]")
        return 1

    accs = {a["email"].strip().lower(): a for a in db.list_accounts()}
    for em in emails:
        if em not in accs or not accs[em].get("access_token"):
            log(f"✗ {em} 本地无账号或无 token，退出")
            return 1
        if not (accs[em].get("password") and accs[em].get("totp_secret")):
            log(f"✗ {em} 缺密码/2FA，无法重授权，退出")
            return 1

    # ── 0. 清洗 pw_state 遗留（历史测试的完成记录会污染状态机） ──
    st = json.loads(db.get_setting("pw_state_v1", "{}") or "{}")
    purged = 0
    for em in emails:
        acc = accs[em]
        if str(acc["id"]) in st:
            st.pop(str(acc["id"]))
            purged += 1
    if purged:
        db.set_setting("pw_state_v1", json.dumps(st, separators=(",", ":")))
    log(f"状态清洗: 移除遗留条目 {purged} 个")

    # ── 1. 搭测试台 ─────────────────────────────────────────────
    cfg_id = None
    c = db.conn()
    cur = c.execute(
        "INSERT INTO team_configs(name, workspace_id, enabled, auto_pipeline, auto_refill, seat_type,"
        " sub2api_group_ids, created_at, updated_at) VALUES(?,?,0,0,0,'prolite',?,?,?)",
        ("test-revive-一次性", "00000000-0000-0000-0000-000000000000", str(TEST_GROUP),
         int(time.time()), int(time.time())))
    c.commit()
    cfg_id = int(cur.lastrowid)
    log(f"测试台: cfg{cfg_id}（停用，分组{TEST_GROUP}）")

    seat_ids = []
    try:
        for em in emails:
            sid = db.team_add_seat(cfg_id, {"email": em, "status": "active", "source": "manual",
                                            "seat_type": "prolite", "note": "复活测试"})
            seat_ids.append(sid)
        log(f"席位插入 {len(seat_ids)} 个（active，过在团闸门）")

        # ── 2. 翻 error 模拟 401 死号 ───────────────────────────
        fps_before = {}
        for em in emails:
            hit = s2_get(em)
            if not hit:
                log(f"✗ {em} 不在 sub2api 池里，先推送…")
                return 1
            fps_before[em] = fp(hit)
            s2_put(hit["id"], {"status": "error"})
        time.sleep(1)
        for em in emails:
            hit = s2_get(em)
            log(f"死号就绪: {em[:34]} status={hit.get('status')} schedulable={hit.get('schedulable')}")

        # ── 3/4. 守望多轮：重授权 → 瞬时失败自动退避重试 ──────────
        # 退避间隔真实是 5m/10m/20m/30m —— 测试用清零 next_retry 加速等待，
        # 但退避计数/分类/状态机全是真实代码路径。
        acc_ids = {accs[em]["id"]: em for em in emails}
        done = set()  # 授权成功的 acc_id
        fail_rounds = 0
        for rnd in range(1, 6):
            if len(done) == len(emails):
                break
            # 加速：清掉测试账号的退避等待
            st = json.loads(db.get_setting("pw_state_v1", "{}") or "{}")
            for aid in acc_ids:
                if str(aid) in st and st[str(aid)].get("next_retry"):
                    st[str(aid)].pop("next_retry")
            db.set_setting("pw_state_v1", json.dumps(st, separators=(",", ":")))

            log(f"── 守望第 {rnd} 轮 ──")
            r = http("/api/sub2api/poolwatch/run", "POST", {}, timeout=300)
            res = r.get("result") or r
            log(f"结果: {json.dumps({k: v for k, v in res.items() if v and k not in ('at', 'errors')}, ensure_ascii=False)}")

            # 盯本轮在飞任务
            st = json.loads(db.get_setting("pw_state_v1", "{}") or "{}")
            watch = {int(k): v["job"] for k, v in st.items()
                     if v.get("job") and int(k) in acc_ids and int(k) not in done}
            if not watch:
                if res.get("reauth") == 0 and len(done) < len(emails):
                    fail_rounds += 1
                    log(f"  ⚠ 本轮无新任务（{fail_rounds} 次）")
                    if fail_rounds >= 3:
                        log("✗ 连续多轮无重授权触发 —— FAIL")
                        return 1
                continue
            log(f"  在飞 {len(watch)} 个，盯终态（最长 8 分钟）…")
            deadline = time.time() + 480
            while time.time() < deadline:
                pending = False
                for aid, jid in watch.items():
                    if aid in done:
                        continue
                    job = db.get_job(jid) or {}
                    if job.get("status") == "success":
                        done.add(aid)
                        log(f"  ✓ job{jid} {acc_ids[aid][:30]} → success")
                    elif job.get("status") == "failed":
                        # 瞬时故障 → 删 job 记录允许下轮重试（模拟退避到期）
                        msg = (job.get("message") or "")[:80]
                        log(f"  ⚠ job{jid} {acc_ids[aid][:30]} → failed（{msg}）→ 退避重试")
                        st = json.loads(db.get_setting("pw_state_v1", "{}") or "{}")
                        ent = st.get(str(aid), {})
                        if "job" in ent:
                            ent.pop("job")
                            db.set_setting("pw_state_v1", json.dumps(st, separators=(",", ":")))
                    else:
                        pending = True
                if not pending:
                    break
                time.sleep(8)
            else:
                log("✗ 任务超时未完 —— FAIL")
                return 1

        if len(done) < len(emails):
            log(f"✗ 重授权未完成: {len(done)}/{len(emails)} —— FAIL")
            return 1
        log(f"重授权全部成功（{len(done)}/{len(emails)}，含退避重试）")

        # ── 5. 推回扫尾（部分号可能已在重试轮推回，这里补齐剩余） ──
        for rnd in range(1, 4):
            log(f"── 推回扫尾第 {rnd} 轮 ──")
            r = http("/api/sub2api/poolwatch/run", "POST", {}, timeout=300)
            res = r.get("result") or r
            log(f"结果: {json.dumps({k: v for k, v in res.items() if v and k not in ('at', 'errors')}, ensure_ascii=False)}")
            time.sleep(2)
            alive = sum(1 for em in emails if (s2_get(em) or {}).get("status") == "active")
            if alive == len(emails):
                break
        else:
            log(f"✗ 推回未完成 —— FAIL")
            return 1

        # ── 6. 三连验证 ─────────────────────────────────────────
        time.sleep(2)
        ok = True
        for em in emails:
            hit = s2_get(em)
            fp_now = fp(hit)
            checks = {
                "status=active": hit.get("status") == "active",
                "schedulable=true": hit.get("schedulable") is True,
                "凭证已更新": fp_now and fp_now != fps_before[em],
            }
            line = " | ".join(f"{'✓' if v else '✗'}{k}" for k, v in checks.items())
            log(f"验证 {em[:30]}: {line}")
            ok = ok and all(checks.values())
        log("═══ PASS —— 复活机制全链路正常 ═══" if ok else "═══ FAIL ═══")
        return 0 if ok else 1
    finally:
        # ── 7. 还原现场 ─────────────────────────────────────────
        for sid in seat_ids:
            c.execute("DELETE FROM team_seats WHERE id=?", (sid,))
        c.execute("DELETE FROM team_configs WHERE id=?", (cfg_id,))
        c.commit()
        log(f"现场已还原（测试台 cfg{cfg_id} + {len(seat_ids)} 席位已删）")


if __name__ == "__main__":
    raise SystemExit(main())
