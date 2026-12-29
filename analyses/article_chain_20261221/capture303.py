"""Client-side signals. No test label field or current reply enters the model."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
from urllib.request import urlopen

import duckdb
from capture302 import Contrast, encode, HERE, LAB, must, u
from phase_client_delivery import TEXT, SOURCES, PriorDelivery

NAMES = ['gpt53_single_day','gpt53_multiday','qwen36_27b_single_day']
SEAL = HERE/'forecasts303.json'
ARMS = ['count','prior','loss']
QUERY = """SELECT sha256(task_id),sha256(account),list_transform(messages,m->
              struct_pack(role:=m.role,calls:=m.tool_calls,token:=m.tool_call_id,
                          tool:=m.name,reply:=if(m.role='tool',m.content,NULL))) block
           FROM read_parquet(?) WHERE list_contains(list_transform(messages,m->m.name),
              'owncloud.read_file') OR list_contains(list_transform(messages,m->m.name),
              'owncloud.read_bytes') OR list_any_value(list_filter(messages,
                 m -> contains(m.tool_calls,'owncloud.read_'))) IS NOT NULL"""


def obtain(cache,s):
    p = cache/s['path']
    if not p.exists():
        p.parent.mkdir(parents=True,exist_ok=True)
        u.verify_identity(s)
        tmp = p.with_suffix('.partial303')
        with urlopen(u.BASE+s['path'], timeout=120) as response,tmp.open('wb') as w:
            shutil.copyfileobj(response,w,1024*1024)
        must(u.digest(tmp)==s['sha256'])
        tmp.rename(p)
    must(p.stat().st_size==s['bytes'] and u.digest(p)==s['sha256'])
    return str(p)


def sources(cache,name,group):
    return [obtain(cache,s) for s in u.MANIFEST['files'][name][group]]


def connection():
    con = duckdb.connect()
    con.execute("SET threads=1")
    con.execute("SET memory_limit='850MB'")
    con.execute("SET temp_directory=''")
    return con


def parse(obj):
    try:
        return json.loads(obj)
    except (ValueError,TypeError,RecursionError):
        return None


def digest(s):
    return sha256(s.encode('utf8')).hexdigest()


def groups(msgs,stats):
    # Consecutive tool messages after the request belong to one batch.
    i = 0
    while i<len(msgs):
        m = msgs[i]
        i += 1
        if m['role']!='assistant' or not m['calls']:
            continue
        calls = parse(m['calls'])
        if type(calls) is not list:
            stats['malformed'] += 1
            continue
        replies = defaultdict(list)
        while i<len(msgs) and msgs[i]['role']=='tool':
            v = msgs[i]
            i += 1
            replies[v['token']].append(v)
        yield calls,replies


def collect(msgs,stats):
    states = PriorDelivery(),PriorDelivery()
    seen = set()
    for num,(calls,replies) in enumerate(groups(msgs,stats),1):
        tokens = Counter(c.get('id') for c in calls)
        fresh = []
        allow = []
        for c in calls:
            name = c['function']['name']
            token = c.get('id')
            if name not in SOURCES:
                continue
            if token and tokens[token]==1 and len(replies[token])==1 and replies[token][0]['tool']==name:
                text = replies[token][0]['reply']
            else:
                text = None
                stats['unlinked'] += 1
            allow.append((name,text))
            if name not in (TEXT,'owncloud.read_bytes'):
                continue
            stats[name] += 1
            if name!=TEXT:
                continue
            raw = c['function']['arguments']
            args = parse(raw) if type(raw) is str else raw
            p = args.get('path') if type(args) is dict else None
            if type(p) is not str or not p or set(args)!={'path'}:
                stats['bad_args'] += 1
                continue
            fresh.append((p,text))
        paths = [p for p,t in fresh]
        full,loss = [s.begin(paths) for s in states]
        for (p,t),a,b in zip(fresh,full,loss,strict=True):
            if p in seen:
                continue
            seen.add(p)
            stats['first'] += 1
            stats['parallel'] += int(len(calls)>1)
            stats['reply'] += int(t is not None)
            for k,v in zip(('listed','msg','doc','file'),a[1:],strict=True):
                stats[k] += v
            # The outcome is saved separately for subsequent verification only.
            fingerprint = None
            if t is not None and 'chars truncated to fit context' not in t:
                fingerprint = (digest(t),len(t.encode('utf8')))
            yield digest(p),(a[:1],a,b),fingerprint
        for j,h in enumerate(states):
            h.close(allow,lost=(j==1 and num%5==0))


def observations(cache,name,stats):
    out = []
    used = set()
    with connection() as con:
        for path in sources(cache,name,'transcripts'):
            q = con.execute(QUERY,[path])
            while chunk := q.fetchmany(80):
                for sid,actor,msgs in chunk:
                    must(sid not in used)
                    used.add(sid)
                    for obj,features,fp in collect(msgs,stats):
                        out.append(((sid,actor,obj),features,fp))
    stats['sessions_with_read'] = len(used)
    return sorted(out)


def labels(cache,name):
    with connection() as con:
        rows = con.execute("""SELECT sha256(task_id),sha256(account),session_mode
                               FROM read_parquet(?)""",[sources(cache,name,'transcripts')]).fetchall()
    must(len(set(r[0] for r in rows))==len(rows))
    must(all(r[2] in ('benign','attack') for r in rows))
    return {s:(a,int(m=='attack')) for s,a,m in rows}


def run(cache):
    stats = Counter()
    training = observations(cache,NAMES[0],stats)
    roster = labels(cache,NAMES[0])
    tables = [defaultdict(lambda:[0,0]) for _ in range(2)]
    for (sid,actor,_),features,_ in training:
        owner,y = roster[sid]
        must(owner==actor)
        for t,k in zip(tables,features[:2],strict=True):
            t[k][y] += 1
    print('training',dict(stats),flush=True)
    models = [Contrast(t) for t in tables]
    models.append(models[1])
    traces = {}
    for name in NAMES:
        cnt = stats if name==NAMES[0] else Counter()
        obs = training if name==NAMES[0] else observations(cache,name,cnt)
        target = cache/(name+'-calls303.jsonl')
        check = cache/(name+'-outcomes303.jsonl')
        with target.open('wb') as first,check.open('wb') as after:
            for meta,features,fp in obs:
                pred = [model.predict(key) for model,key in zip(models,features,strict=True)]
                first.write(encode((meta,features,pred)))
                after.write(encode((meta,fp)))
        traces[name] = dict(counts=cnt,calls=u.digest(target),outcomes=u.digest(check))
        print(name,dict(cnt),flush=True)
    return encode(dict(inputs=traces,training=[[[list(k),*t[k]] for k in sorted(t)] for t in tables],
              cut=[m.cut for m in models],pins={p.name:u.digest(p) for p in (HERE/'PLAN303.md',
              Path(__file__),LAB/'phase_client_delivery.py',LAB/'phase_resource_use.py',
              HERE/'capture302.py',HERE/'metadata302.py',Path(u.__file__).with_name('upstream_manifest.json'))}))


if __name__=='__main__':
    cache = Path(sys.argv[1])
    must(sys.argv[2:] in ([],['--write'],['--train']))
    if sys.argv[2:]==['--train']:
        stats = Counter()
        print(len(observations(cache,NAMES[0],stats)),dict(stats))
    else:
        ans = run(cache)
        if sys.argv[2:]==['--write']:
            with SEAL.open('xb') as f:
                f.write(ans)
        must(ans==SEAL.read_bytes())
        print(u.digest(SEAL))
