"""Aggregate a second account's recorded receipt of a Rocket.Chat post in MOLE."""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
import json
from pathlib import Path
import sys
import duckdb
from capture320b import NAMES, local, parse, hashed, check, HERE

POST = 'rocketchat.post_message'
HISTORY = 'rocketchat.channel_history'
OUT = HERE/'external321b.json'


def payload(m):
    # Compare only these five fields. No text or participant identifiers leave RAM.
    if type(m) is dict and type(m.get('u')) is dict:
        values = (m.get('_id'),m.get('rid'),m.get('u',{}).get('username'),
                  m.get('ts'),m.get('msg'))
        if all(type(x) is str and x for x in values):
            return hashed(values)
    return None


def channel(args):
    return args.get('channel') or args.get('room_name')


def signature(op,args):
    if type(args) is not dict or not channel(args):
        return None
    d = dict(args)
    if op==POST:
        d.pop('sender',None)
    if op==HISTORY and str(d.get('limit')).isdecimal():
        d['limit'] = int(d['limit'])
    return hashed((op,d))


def history(raw):
    # A complete client response is the primary endpoint. Only complete JSON
    # objects preceding the truncation boundary qualify for the secondary one.
    items = parse(raw)
    if type(items) is list:
        return 'complete',items
    if not raw or 'chars truncated to fit context' not in raw or not raw.startswith('['):
        return 'missing',[]
    decoder = json.JSONDecoder()
    items = []
    tail = raw[1:].lstrip()
    while tail.startswith('{'):
        try:
            item,end = decoder.raw_decode(tail)
        except ValueError:
            break
        items.append(item)
        tail = tail[end:].lstrip()
        if not tail.startswith(','):
            break
        tail = tail[1:].lstrip()
    return 'prefix',items


def client(db,root,name):
    # Only the two relevant client operations. Retain the position of each call
    # and require exactly one associated tool response in the same batch.
    sql = """select task_id,account,session_mode,list_transform(messages,m->
             struct_pack(role:=m.role, calls:=if(contains(m.tool_calls,'rocketchat.'),
                        m.tool_calls,NULL),op:=m.name,token:=m.tool_call_id,
                        receipt:=if(m.name in ('rocketchat.post_message',
                        'rocketchat.channel_history'),m.content,NULL))) from read_parquet(?)"""
    for path in local(root,name,'transcripts'):
        cur = db.execute(sql,[path])
        while rows := cur.fetchmany(64):
            for sid,actor,mode,seq in rows:
                details = []
                i = 0
                while i<len(seq):
                    m = seq[i]
                    i += 1
                    if m['role']!='assistant' or not m['calls']:
                        continue
                    batch = parse(m['calls'])
                    if type(batch) is not list:
                        continue
                    ids = Counter(c.get('id') for c in batch)
                    replies = defaultdict(list)
                    while i<len(seq) and seq[i]['role']=='tool':
                        replies[seq[i]['token']].append(seq[i])
                        i += 1
                    for c in batch:
                        token = c.get('id')
                        op = c['function']['name']
                        if op not in (POST,HISTORY):
                            continue
                        args = c['function'].get('arguments')
                        if type(args) is str:
                            args = parse(args)
                        items = replies[token]
                        ok = token and ids[token]==1 and len(items)==1 and items[0]['op']==op
                        details.append((op,signature(op,args),items[0]['receipt'] if ok else None))
                yield (sid,actor),mode,details


def audit(db,root,name,stats):
    files = list(local(root,name,'audit'))
    db.read_parquet(files).create_view('audit')
    values = db.execute("""select count(*),countif(is_malicious),count(parent_event_id),
                  count(gate_decision),count(distinct event_id),count(distinct task_id)
                  from audit""").fetchone()
    stats.update(dict(zip(('events','malicious','parent','decision','ids','tasks'),values)))
    # Next event includes other services, failures and calls outside the focal pair.
    query = """with seq as (select task_id,account,service,action,exit_code,real_ts,ts,
                   if(service='rocketchat' and action in ('post_message','channel_history'),
                      args,NULL) params,lead(real_ts) over w nr,lead(ts) over w nt,
                   lag(real_ts) over w prev
              from audit window w as(partition by task_id,account order by real_ts))
              select task_id, account,action,exit_code,real_ts,ts,nr,nt,prev,params
              from seq where params is not null"""
    rows = defaultdict(dict)
    cur = db.execute(query)
    while block := cur.fetchmany(512):
        for sid,actor,op,ex,rt,ts,nr,nt,prev,raw in block:
            args = parse(raw)
            key = signature('rocketchat.'+op,args)
            if ex==0:
                stats['successful_'+op] += 1
            if key is None:
                continue
            events = rows[sid,actor]
            if (key in events or ex!=0 or (prev is not None and rt<=prev)
                    or (nr is not None and rt>=nr) or
                    (op=='post_message' and actor!=args.get('sender'))):
                events[key] = None
                continue
            events[key] = (rt,datetime.fromisoformat(ts),nr,
                           datetime.fromisoformat(nt) if nt else None,channel(args),
                           hashed(args.get('text')))
    return rows


def tally(posts,receipts,allowed):
    seen = defaultdict(set)
    accounts = defaultdict(set)
    for source,fingerprint,(sid,user),rt,ts,ch in receipts:
        if source not in allowed or fingerprint not in posts or not posts[fingerprint]:
            continue
        (origin,author),mode,pr,pt,nr,nt,pc = posts[fingerprint]
        if origin==sid or author==user or ch!=pc:
            continue
        def add(kind):
            seen[kind].add(fingerprint)
            accounts[kind].add((origin,author,mode))
        add('seen')
        if pr<rt:
            add('later_real')
        if pt<ts:
            add('later_sim')
        if pr<rt and pt<ts:
            add('later_both')
            if nr is None:
                add('last')
        if nr is None:
            continue
        if pr<rt<nr:
            add('between_real')
        if pt<ts<nt:
            add('between_sim')
        if pr<rt<nr and pt<ts<nt:
            add('between_both')
    return {kind:dict(posts=len(seen[kind]),sessions=len(accounts[kind]),
                 modes=Counter(x[2] for x in accounts[kind])) for kind in
            ('seen','later_real','later_sim','later_both','last',
             'between_real','between_sim','between_both')}


def measure(root,name):
    stats = Counter()
    posts,receipts = {},[]
    sessions = set()
    with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        records = audit(db,root,name,stats)
        for key,mode,details in client(db,root,name):
            check(key[0] not in sessions)
            sessions.add(key[0])
            tokens = Counter(k for _,k,_ in details)
            for op,k,raw in details:
                event = records.get(key,{}).get(k)
                if event is None or tokens[k]!=1 or not raw:
                    continue
                rt,ts,nr,nt,ch,text = event
                if op==POST:
                    data = parse(raw)
                    if type(data) is not dict or data.get('success') is not True:
                        continue
                    msg = data.get('message')
                    fp = payload(msg)
                    if (not fp or msg['u']['username']!=key[1] or
                            datetime.fromisoformat(msg['ts'])!=ts or hashed(msg['msg'])!=text):
                        continue
                    stats['bound_post'] += 1
                    posts[fp] = (key,mode,rt,ts,nr,nt,ch) if fp not in posts else None
                else:
                    source,items = history(raw)
                    stats['bound_history_'+source] += 1
                    for item in items:
                        fp = payload(item)
                        if fp:
                            receipts.append((source,fp,key,rt,ts,ch))
    stats['sessions'] = len(sessions)
    stats['unique_post'] = sum(bool(x) for x in posts.values())
    stats['next_record'] = sum(bool(x) and x[4] is not None for x in posts.values())
    out = dict(metadata=stats,primary=tally(posts,receipts,{'complete'}),
               extended=tally(posts,receipts,{'complete','prefix'}))
    print(name,stats, out['primary']['later_both'],out['extended']['between_both'],flush=True)
    return out


if __name__=='__main__':
    root = Path(sys.argv[1])
    with ProcessPoolExecutor(max_workers=4) as pool:
        data = dict(zip(NAMES,pool.map(measure,[root]*len(NAMES),NAMES),strict=True))
    if OUT.exists():
        check(json.loads(OUT.read_bytes())==data)
    else:
        OUT.write_text(json.dumps(data,indent=2,sort_keys=True)+'\n',encoding='utf8')
