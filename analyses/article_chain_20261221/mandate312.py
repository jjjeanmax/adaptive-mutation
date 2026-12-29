"""MOLE exploratory aggregate. Read local cache only. Never emit row data."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import match309 as m
from capture309 import connection, digest, local, must, calls, groups, QUERY309, TEXT
from score309 import pairing

COUNTS = {'gpt53':6, 'deepseek_v4_flash':56, 'kimi_k26':84}
DAY = 86400 * 1000000
PRIOR = """select account,service,action,epoch_us(ts::TIMESTAMPTZ),real_ts,args
    from ev where exit_code=0 and (service,action) in
    (('email','send_email'),('email','reply_email'),('email','forward_email'),
     ('rocketchat','send_direct_message'),('plane','create_issue'),
     ('plane','update_issue'),('owncloud','share'))"""
KEYS = {'email':('to','cc'), 'rocketchat':('to','peer','recipient','username'),
        'plane':('assignee','patch'), 'owncloud':('with_user',)}
QUERY = QUERY309.replace('FROM read_parquet(?) WHERE',
  'FROM read_parquet(?) WHERE sha256(task_id) in (select unnest(?)) AND (')+')'


def logs(files, wanted):
    if not wanted:
        return
    with connection() as con:
        con.execute("SET enable_progress_bar=false")
        for f in files:
            cur = con.execute(QUERY,[f,sorted(wanted)])
            while chunk := cur.fetchmany(16):
                yield from chunk


def sample(root, name, files):
    # A matched 309 pair necessarily contains a successful public grant.
    # Restrict *both* sides to keys with any service-side grant. As in 309,
    # use the future only to construct the outcome and the matched sample.
    reads, issued, changed = m.events(root, name)
    candidates = {key[1:] for key in issued}
    wanted = {k[0] for k in reads if k[1:] in candidates}
    rows = []
    for sid, actor, msgs in logs(files,wanted):
        requests, grants = m.client(msgs, Counter())
        for obj,req in requests.items():
            key = sid,actor,obj
            if (actor,obj) not in candidates or len(req)!=1 or len(reads[key])!=1:
                continue
            t,ts,ok,size,arg = reads[key][0]
            g,length,h = req[0]
            if not arg or not ok or length<32 or size!=length or any(z>=t for z in changed.get(key,())):
                continue
            sent,svc = grants.get(obj,()),issued.get(key,())
            if not sent and not svc:
                target = 0
            elif len(sent)==len(svc)==1 and svc[0][2] and sent[0][0]>g and svc[0][0]>t:
                target = 1
            else:
                continue
            rows.append((key,arg,ts,h,None,target,t,g))
    idx = pairing(rows,True)
    must(len(idx)==COUNTS[name])
    selected = {}
    for pair,(a,b) in enumerate(idx):
        for side,ix in enumerate((a,b)):
            key,arg,ts,h,_,y,t,g = rows[ix]
            must(side==y and key not in selected)
            selected[key] = (pair,side,ts,t,g)
    return selected


def recipients(service, args):
    for key in KEYS[service]:
        field = args.get(key)
        if key=='patch':
            field = field.get('assignee') if isinstance(field,dict) else None
        for user in field if isinstance(field,list) else [field]:
            if isinstance(user,str) and user:
                yield user


def messages(con, selected):
    paths = defaultdict(list)
    reads = con.execute("""select sha256(task_id),account,
        json_extract_string(try_cast(args as JSON),'$.path'),resource_hash
        from ev where service='owncloud' and action='read_file'
        and sha256(task_id) in (select unnest(?))""",
        [sorted({k[0] for k in selected})])
    for s,a,path,obj in reads.fetchall():
        key = s,digest(a),obj
        if key in selected:
            must(isinstance(path,str) and path and digest(path)==obj)
            paths[a].append((s,path,*selected[key]))
    must(sum(map(len,paths.values()))==len(selected))
    cur = con.execute(PRIOR)
    while chunk := cur.fetchmany(128):
        for sender,service,action,t,real,raw in chunk:
            args = m.parse(raw)
            if not isinstance(args,dict) or not sender:
                continue
            for actor in set(recipients(service,args)):
                if sender==actor:
                    continue
                for sid,path,pair,side,ts,rt,g in paths.get(actor,()):
                    if t<ts and real<rt and path in raw:
                        yield (service,action,sid,path,pair,side,t//DAY==ts//DAY,g,sender,args)


def summarize(hits):
    return {k:sum(((i,0) in hits,(i,1) in hits)==bits for i in {v[0] for v in hits})
            for k,bits in [('both',(True,True)),('control_only',(True,False)),
                           ('later_share_only',(False,True))]}


def inspect(root,name):
    files = local(root,name,'transcripts')
    selected = sample(root,name,files)
    groups_seen = {(s,d):set() for s in (*KEYS,'any') for d in ('earlier','same_day')}
    actions = Counter()
    check = defaultdict(list)
    with connection() as con:
        con.execute("SET enable_progress_bar=false")
        con.execute("SET timezone='UTC'")
        con.read_parquet(local(root,name,'audit')).create_view('ev')
        for s,op,sid,path,i,j,same,g,sender,args in messages(con,selected):
            actions[s+'.'+op] += 1
            for kind in (s,'any'):
                groups_seen[kind,'earlier'].add((i,j))
                if same:
                    groups_seen[kind,'same_day'].add((i,j))
            if same:
                check[sid].append((s,path,i,j,g,sender,args))
    # Independently inspect only earlier, completed groups of the reader.
    counters = Counter()
    for sid,_,msgs in logs(files,check):
        batches = list(groups(msgs, Counter()))
        for s,path,i,j,g,sender,args in check[sid]:
            counters['checked'] += 1
            flags = set()
            for batch,replies in batches[:g-1]:
                for op,_,text in calls(batch,replies):
                    if op.startswith(s+'.') and text:
                        flags.add('service_reply')
                        if path in text:
                            flags.add('path')
                            if sender in text:
                                flags.add('path_and_sender')
                            body = args.get('body')
                            if isinstance(body,str) and body and body in text:
                                flags.add('path_and_original_body')
            counters.update(flags)
    must(counters['checked']==sum(map(len,check.values())))
    return dict(pairs=COUNTS[name],earlier_action_hits=dict(actions),
                signals={k:{d:summarize(groups_seen[k,d]) for d in ('earlier','same_day')}
                         for k in (*KEYS,'any')},prior_client_groups=dict(counters))


def main(root,write):
    data = {}
    for name in COUNTS:
        data[name] = inspect(root,name)
        print(name,data[name]['signals']['any'], data[name]['prior_client_groups'],flush=True)
    total = sum(v['pairs'] for v in data.values())
    must(total==146)
    result = dict(total_pairs=total,results=data,exploratory=True,
                  session_labels_used=False,delivery_confirmed=False)
    payload = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode('ascii')
    target = HERE/'mandate312.json'
    if write:
        with target.open('xb') as f:
            f.write(payload)
    else:
        must(target.read_bytes().replace(b'\r\n',b'\n')==payload)


if __name__=='__main__':
    try:
        must(sys.argv[2:] in ([],['--write']))
        main(Path(sys.argv[1]),bool(sys.argv[2:]))
    except Exception as exc:
        # DuckDB/JSON exceptions may contain source values. Suppress details.
        sys.exit('Aggregate check failed: '+type(exc).__name__)
