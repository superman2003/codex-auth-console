import sqlite3, time, json, urllib.request, os

B11 = ['4i7szvkeb6y@a.ailoveskfc.top','qfvhnenucgi@e.ailoveskfc.top','nxun6joy5g0@a.ailoveskfc.top','cpfyxttqk@a.ailoveskfc.top','fkubestvue@a.ailoveskfc.top','j9owjr0m1ki@b.ailoveskfc.top','f0abrakiri8@a.ailoveskfc.top','ftzsndrqauu@b.ailoveskfc.top']
start = time.time()
exported = False

while time.time() - start < 3600 and not exported:
    conn = sqlite3.connect('data/codex_auth.db')
    since = time.time() - 2400
    done = 0
    tails = {}
    for em in B11:
        msgs = [x[0] for x in conn.execute('SELECT message FROM team_logs WHERE config_id=8 AND email=? AND ts>? AND action LIKE "pipeline%" ORDER BY ts, id', (em, since))]
        if any('token 已写入' in m or 'token 已就绪' in m for m in msgs):
            done += 1
        else:
            tails[em.split('@')[0]] = (msgs[-1][:40] if msgs else '无日志')
    conn.close()
    print(f'[扫描] {done}/8', flush=True)
    if done == 8:
        req = urllib.request.Request('http://127.0.0.1:8787/api/team/8/export-seats')
        d = json.loads(urllib.request.urlopen(req, timeout=40).read())
        want = set(e.lower() for e in B11)
        accs = [a for a in (d.get('accounts') or []) if (a.get('name') or '').lower() in want]
        out = {'exported_at': d.get('exported_at'), 'proxies': d.get('proxies') or [], 'accounts': accs}
        dst = os.path.join(r'C:\Users\Administrator\Desktop', 'sub2api-批次11-11-27(5).json')
        json.dump(out, open(dst, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
        ok = sum(1 for a in accs if (a.get('credentials') or {}).get('access_token') and (a.get('credentials') or {}).get('refresh_token'))
        ws = set(((a.get('credentials') or {}).get('chatgpt_account_id') or '')[:8] for a in accs)
        print(f'[导出完成] {len(accs)}席 token{ok}/8 ws={ws}', flush=True)
        exported = True
        break
    for k, v in list(tails.items())[:3]:
        print(f'  … {k}: {v}', flush=True)
    time.sleep(60)
print('[守望结束]', '已导出' if exported else '超时未齐', flush=True)
