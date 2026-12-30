import json, time, urllib.request

def post(path, payload, timeout=170):
    req = urllib.request.Request('http://127.0.0.1:8787' + path,
        data=json.dumps(payload).encode(), headers={'Content-Type': 'application/json'})
    return json.loads(urllib.request.urlopen(req, timeout=timeout).read())

B8 = ['6ssw0rhe0ji@a.ailoveskfc.top----L6na1Uzyf!A1----KYXCTEZMXZMINZBIOKQBXEF27FU2VUOY','rilwsv5amn4@a.ailoveskfc.top----5T3zE05Sp!A1----N6NNC42452HJTPA224O5PQTGR5RT7VWS','kkpurumudg@a.ailoveskfc.top----ZToHzzN13!A1----5IBOQNF2SAZRHTVG2TCAQ5D26P6DGGAJ','vurkjdp6mos@a.ailoveskfc.top----8K15yXK3t!A1----BNQA3VSCWT4VIWJP3IYWV7RJEL2LAX6F','tqvthaz0d8a@a.ailoveskfc.top----lWjyMhica!A1----W3ZP5JHJSSFSJS7VN4XSTNJIRJT2FDHS','lcif8fdi2mk@a.ailoveskfc.top----VIOGUWeW2!A1----QE7OKK2SL7UBHJQH447EKDZ6UTDXRAZG','8buyog5rrmy@b.ailoveskfc.top----A0P9HhWKn!A1----3KCEAOCMBY4UNZWOP3BHRGZDUFQVRZ4Q','fcizjvb4wjw@a.ailoveskfc.top----Mg41Tt38F!A1----NRZPDWWI2IIH2OMKYWY3ZBKJ3YKOMQY6']
B9 = ['f5efbz6ywi8@a.ailoveskfc.top----oW8effwZ8!A1----HRUIVPAMQCA677KTMMUWTB2XUV5SFWVZ','lnjftxv8foo@a.ailoveskfc.top----YRncvXDzz!A1----KKNVJXZPEYRC3TNPCLCMQU6IFGXAHRWV','zzatmtzyoyw@a.ailoveskfc.top----GUucXzebj!A1----5ZFZT7ELOERIGFGVFVSATMG445TI7MZ3','lvfqobo4yrk@a.ailoveskfc.top----7KSi6OCvw!A1----G5D62Q4OAUUAVKEPH2Y2A2SVTQ4RWV56','vccr01uak10@a.ailoveskfc.top----u9APfHR6l!A1----Z5WAFWEE4BFRDFWYWJP6OUWLRVEBWELE','sjy5xvg8kqe@b.ailoveskfc.top----GPzkEvJy3!A1----YV2YBQBLEKKEXC54K5LBQVFP7IXN2ULQ','nf7ds2npkq@a.ailoveskfc.top----f0itdLbwJ!A1----M7DMYYIAAKRHPSV6XOYXP3O7TLLJQPOF','um6y4yhv9ic@a.ailoveskfc.top----HLelVvsYT!A1----QOSWY5QW2YINUULSN7LFN5EKC4BUV3IE']
B10 = ['kelidwlm9i@a.ailoveskfc.top----TGuf9r2b8!A1----JHR6JFXB3DDP6YTOD4SX2K3GM52MDRZP','3tgvyl7g9xo@a.ailoveskfc.top----DmHmr2Opl!A1----L4KVON7EYJRESNPCOQG6Y2IDZGYAFX75','nisfbr7jyr4@b.ailoveskfc.top----n7Iiei7yR!A1----XLPYOODRY5FMVE27B4SISRC6EEB7CS22','00bo3u5asak@a.ailoveskfc.top----UQhk9qYmk!A1----TLGCHJ5OTQG6W7GMS5JRRTCFO67MC6QU','v8krncv4v6i@a.ailoveskfc.top----KUOLdkkXK!A1----SIMW7YKWSSVGHRUE372VO3QR54F45KKT','xrtdvegitnq@a.ailoveskfc.top----3u1K99uMf!A1----B3YN5LM5OX442O3JHW6CRINAJQBF3JKP','4z7oxkifzqa@a.ailoveskfc.top----3GthTKYSu!A1----PY63RN2DXZBTNJTWEFCKMTB5GC7J7AYK','hadpfp3x3f0@a.ailoveskfc.top----V5sjpaYXi!A1----DLI3SSKIZQUVWDHPSXTDYCLAVEP7V6HX']

for cid, batch, name in ((6, B8, 'cpa-batch8'), (7, B9, 'cpa-batch9'), (4, B10, 'cpa-batch10')):
    try:
        r = post(f'/api/team/{cid}/invite', {'emails': batch, 'source': name})
        res = r.get('result') or {}
        print(f'cfg{cid} 邀请: 成功{len(res.get("account_invites") or [])} 失败{len(res.get("errored_emails") or [])}', flush=True)
    except Exception as e:
        print(f'cfg{cid} 邀请异常: {str(e)[:100]}', flush=True)
    emails = [l.split('----')[0] for l in batch]
    try:
        r = post(f'/api/team/{cid}/pipeline', {'emails': emails}, timeout=20)
        print(f'cfg{cid} pipeline: 启动{len(r.get("started") or [])} 跳过{len(r.get("already_running") or [])}', flush=True)
    except Exception as e:
        print(f'cfg{cid} pipeline异常: {str(e)[:100]}', flush=True)
print('三线全部点火完毕', flush=True)
