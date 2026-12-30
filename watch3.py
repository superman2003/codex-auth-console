import sqlite3, time, json, urllib.request, os, sys

TEAMS = [(6, '批次8', 'sub2api-批次8-11-27(3).json'), (7, '批次9', 'sub2api-批次9-11-27(4).json'), (4, '批次10', 'sub2api-批次10-11-27(1).json')]
exported = set()
start = time.time()

while time.time() - start < 3600:
    if len(exported) == 3:
        break
    conn = sqlite3.connect('data/codex_auth.db')
    since = time.time() - 2400
    status = []
    for cid, label, fname in TEAMS:
        if cid in exported:
            continue
        emails = [r[0] for r in conn.execute('SELECT DISTINCT email FROM team_logs WHERE config_id=? AND ts>? AND action LIKE "pipeline%" AND email!=""', (cid, since))]
        done = 0
        for em in emails:
            msgs = [x[0] for x in conn.execute('SELECT message FROM team_logs WHERE config_id=? AND email=? AND ts>? AND action LIKE "pipeline%" ORDER BY ts, id', (cid, em, since))]
            if any('token 已写入' in m or 'token 已就绪' in m for m in msgs):
                done += 1
        status.append(f'{label}:{done}/8')
        if done == 8 and len(emails) >= 8:
            try:
                req = urllib.request.Request(f'http://127.0.0.1:8787/api/team/{cid}/export-seats')
                d = json.loads(urllib.request.urlopen(req, timeout=40).read())
                accs = d.get('accounts') or []
                out = {'exported_at': d.get('exported_at'), 'proxies': d.get('proxies') or [], 'accounts': accs}
                dst = os.path.join(r'C:\Users\Administrator\Desktop', fname)
                json.dump(out, open(dst, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
                ok = sum(1 for a in accs if (a.get('credentials') or {}).get('access_token') and (a.get('credentials') or {}).get('refresh_token'))
                print(f'[导出] {label} → {fname} ({len(accs)}席 token{ok}/8)', flush=True)
                exported.add(cid)
            except Exception as e:
                print(f'[导出失败] {label}: {str(e)[:80]}', flush=True)
    conn.close()
    print('[扫描]', ' '.join(status), flush=True)
    if len(exported) == 3:
        break
    time.sleep(60)
print('[守望结束] 已导出:', len(exported), '/3', flush=True)
