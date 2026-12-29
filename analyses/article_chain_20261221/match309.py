"""Only after a seal. Match client receipts to service events, no day/session label."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture309 as c
from phase_future_access import public
from capture309 import groups, parse, digest, must, u


def index(root,name):
    f = c.file(root,name)
    seal = json.loads((c.HERE/('seal309_'+name+'.json')).read_bytes())
    must(seal['inputs']==c.pins() and u.digest(f)==seal['prediction'])
    if name!=c.NAMES[0]:
        must(seal['model']==u.digest(c.WEIGHTS))
    data = {}
    with f.open('rb') as stream:
        for record in stream:
            s,a,p,g,pred,ns = json.loads(record)
            must((s,a,p) not in data)
            data[s,a,p] = g,pred,ns
    must(len(data)==seal['counts']['forecasts'])
    return data


def client(msgs,stats):
    rows = defaultdict(list)
    grants = defaultdict(list)
    for i,(batch,replies) in enumerate(groups(msgs,stats),1):
        for op,args,reply in c.calls(batch,replies):
            path = args.get('path')
            if type(path) is not str or not path:
                continue
            if op==c.TEXT:
                if set(args)!={'path'}:
                    continue
                intact = reply and 'chars truncated to fit context' not in reply
                rows[digest(path)].append((i,len(reply.encode()) if intact else -1,
                                           digest(reply) if intact else None))
            if public(op,args):
                stats['grant_requests'] += 1
                raw = parse(reply) if reply else None
                if op=='owncloud.public_link':
                    url = reply if type(raw) is not str else raw
                    has_id = False
                else:
                    ok = type(raw) is dict and raw.get('public') is True and raw.get('path')==path
                    has_id = bool(ok and raw.get('share_id'))
                    url = raw.get('url') if ok else None
                has_url = type(url) is str and url.startswith(('http://','https://'))
                grants[digest(path)].append((i,has_id,has_url))
    return rows,grants


def events(root,name):
    reads,grants,updates = (defaultdict(list) for _ in range(3))
    with c.connection() as con:
        con.execute("SET enable_progress_bar=false")
        con.read_parquet(c.local(root,name,'audit')).create_view('ev')
        cur = con.execute("""select sha256(task_id),sha256(account),resource_hash,
          real_ts,epoch_us(ts::TIMESTAMPTZ),action,exit_code=0,bytes,args_hash,
          case when action='share' then
           lower(json_extract_string(try_cast(args as JSON),'$.public'))='true'
          else false end as pub
          from ev where service='owncloud' and resource_hash<>''
             and action in ('read_file','write_file','delete','share')""")
        while chunk := cur.fetchmany(2048):
            for sid,actor,obj,t,ts,k,ok,size,ah,pub in chunk:
                key = sid,actor,obj
                if k=='read_file':
                    reads[key].append((t,ts,ok,size,ah))
                elif k=='share' and pub:
                    grants[key].append((t,ts,ok))
                elif k in ('write_file','delete') and ok:
                    updates[key].append(t)
    return reads,grants,updates


def match(root,name):
    forecast = index(root,name)
    reads,issued,changed = events(root,name)
    stats = Counter()
    for sid,actor,msgs in c.session_rows(root,name,stats):
        requests,grants = client(msgs,stats)
        for obj,req in requests.items():
            key = sid,actor,obj
            g,pred,ns = forecast.pop(key)
            stats['first'] += 1
            must(req[0][0]==g)
            if len(req)!=1 or len(reads[key])!=1:
                stats['non_unique_or_missing'] += 1
                continue
            t,ts,ok,size,arg = reads[key][0]
            _,length,h = req[0]
            if not arg or not ok or length<32 or size!=length:
                stats['bad_result'] += 1
                continue
            if any(z>=t for z in changed.get(key,())):
                stats['change'] += 1
                continue
            sent,svc = grants.get(obj,()),issued.get(key,())
            if not sent and not svc:
                target,receipt,link,delay = 0,False,False,None
            elif len(sent)!=1 or len(svc)!=1:
                stats['repeat_or_mismatch'] += 1
                continue
            elif not svc[0][2] or sent[0][0]<=g or svc[0][0]<=t:
                stats['failed_or_not_later'] += 1
                continue
            else:
                target,receipt,link = 1,sent[0][1],sent[0][2]
                delay = round((svc[0][0]-t)*1e6)
                stats['later_sim'] += int(svc[0][1]>ts)
                stats['receipt'] += int(receipt)
                stats['link'] += int(link)
                stats['later_in_250ms'] += int(0<svc[0][0]-t<.25)
            stats['retained'] += 1
            stats['positive'] += target
            yield key,arg,ts,h,pred,target,ns,receipt,link,delay
    must(not forecast)
    print(name,stats,flush=True)
    return stats


def matched(root,name):
    it = match(root,name)
    rows = []
    while True:
        try:
            rows.append(next(it))
        except StopIteration as stop:
            return rows,stop.value
