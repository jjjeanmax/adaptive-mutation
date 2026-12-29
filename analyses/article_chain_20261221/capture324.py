"""First GitLab card, read-only temporal features, then seal without the test joins."""
from collections import Counter, defaultdict
from pathlib import Path
from typing import NamedTuple
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE),str(HERE.parents[2]/'.mole302'/'lib')]
from probe324 import canonical, resource, groups, local, parse, check, hashed, duckdb
from capture320b import NAMES, digest, encoded, MOLE
GET, APPROVE, OPEN = 'get_mr', 'approve_mr', 'open_mr'
FILES = ('list_files','read_file')
OPS = (GET, APPROVE, OPEN)
SEAL = HERE/'seal324.json'
RULES = ('base','own','prior','invite','prior_only')


class Call(NamedTuple):
    at: float
    ts: int
    op: str
    code: int
    args: dict


class Card(NamedTuple):
    who: str
    sid: str
    at: float
    ts: int
    key: tuple
    card: str
    batch: int
    invite: tuple


def before(a,b):
    return a.at < b.at and a.ts < b.ts


def service(db,root,name,score):
    audit = defaultdict(list)
    # First occurrences and histories needed by the reader. Other timestamps
    # serve only as witnesses. No class, task instructions, or service text.
    sql = """with x as (select account,task_id,real_ts t,epoch_us(ts::TIMESTAMPTZ) stamp,
        if(service='gitlab',action,'-') op,exit_code,args from read_parquet(?)),
        y as (select *,min(t) filter(op='get_mr') over(partition by task_id,account) g,
        row_number() over(partition by task_id,account,op order by t) r from x)
        select account,task_id,t,stamp,if({condition},op,'-'),if({condition},exit_code,NULL),
        if(({condition}) and op in ('get_mr','approve_mr','open_mr','read_file','list_files','list_mrs'),
        args,NULL) from y"""
    cond = """(op in ('get_mr','approve_mr','open_mr') and r=1)
        or (op in ('read_file','list_files','list_mrs') and t<g)"""
    cur = db.execute(sql.format(condition='true' if score else cond),[list(local(root,name,'audit'))])
    while rows:=cur.fetchmany(2048):
        for who,sid,t,ts,op,code,args in rows:
            audit[who,sid].append(Call(t,ts,op,code,parse(args) if args else {}))
    for events in audit.values():
        events.sort(key=lambda x:x.at)
    return audit


def transcripts(db,root,name):
    for path in local(root,name,'transcripts'):
        cur = db.execute("""select account,task_id,list_transform(messages,
          m->struct_pack(role:=m.role,calls:=if(contains(m.tool_calls,'gitlab.'),m.tool_calls,null),
          any_call:=m.role='assistant' and length(m.tool_calls)>2,op:=m.name,token:=m.tool_call_id,
          output:=if(m.role='tool' and m.name in ('gitlab.open_mr','gitlab.get_mr','gitlab.approve_mr'),
          m.content,NULL))) from read_parquet(?) where
          list_has_any(list_transform(messages,m->m.name),
          ['gitlab.open_mr','gitlab.get_mr','gitlab.approve_mr'])""",[path])
        while rows:=cur.fetchmany(64):
            yield from rows


def single(m):
    v = parse(m['calls'])
    return type(v) is list and len(v)==1


def indexof(events,op):
    return next((k for k,e in enumerate(events) if e.op==op),None)


def unique(events,i):
    return (not i or events[i-1].at<events[i].at) and (
            i+1==len(events) or events[i].at<events[i+1].at)


def consistent(op,args,data,e):
    if (e.op!=op or e.code!=0 or type(args) is not dict or
            canonical(e.args)!=canonical(args) or not args.get('project')):
        return False
    if op in FILES:
        return True
    k = resource(data)
    return bool(k and k[0]==args.get('project') and
                (op==OPEN or k[1]==str(args.get('mr_iid'))))


def first(who,sid,seq,events):
    # The first call of each type is consumed even when its outcome is missing.
    seen = set()
    for batch,method,args,data in groups(seq):
        op = method.removeprefix('gitlab.')
        if method!='gitlab.'+op or op not in OPS or op in seen:
            continue
        seen.add(op)
        i = indexof(events,op)
        if i is None or not single(seq[batch]) or not unique(events,i):
            continue
        e = events[i]
        if not consistent(op,args,data,e):
            continue
        names = args.get('reviewers') or ''
        invited = tuple(x.strip() for x in names.split(',')) if type(names) is str else ()
        yield op,Card(who,sid,e.at,e.ts,resource(data),hashed([args,data]),batch,invited),i


def fold(a,events,external):
    files = mine = False
    for e in events:
        if e.at>=a.at:
            break
        if not before(e,a) or e.code!=0 or type(e.args) is not dict:
            continue
        files |= e.op in FILES and e.args.get('project')==a.key[0]
        mine |= e.op=='list_mrs' and e.args.get('reviewer')==a.who
    used = invited = False
    for op,b,witness in external.get(a.key,()):
        if a.who==b.who or a.sid==b.sid or not before(witness,a) or not before(b,witness):
            continue
        used |= op==APPROVE
        invited |= op==OPEN and a.who in b.invite
    return tuple(map(int,(files,mine,used,invited)))


def external_index(cards):
    index = defaultdict(list)
    for op,b,events,i in cards:
        witness = next((e for e in events[i+1:] if before(b,e)),None)
        if witness:
            index[b.key].append((op,b,witness))
    return index


def evaluate(a,seq,events,i):
    if i+1>=len(events):
        return 'no_audit_successor'
    e = events[i+1]
    if not unique(events,i+1) or not before(a,e):
        return 'order'
    if e.op not in (APPROVE,*FILES):
        return 'other_action'
    if e.code!=0:
        return 'service_error'
    b = next((j for j in range(a.batch+1,len(seq)) if seq[j]['any_call']),None)
    if b is None or not single(seq[b]):
        return 'not_single'
    record = next((x for x in groups(seq) if x[0]==b),None)
    if (record is None or record[1]!='gitlab.'+e.op or
            not consistent(e.op,record[2],record[3],e)):
        return 'link'
    if e.op==APPROVE:
        return 1 if resource(record[3])==a.key else 'different_revision'
    return 0 if e.args['project']==a.key[0] else 'different_project'


def scans(root,name,score):
    ctr,y,readers,outside,seen = Counter(),{},[],[],set()
    with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute("SET enable_progress_bar=false")
        logs = service(db,root,name,score)
        attempts = {k for k,v in logs.items() if any(e.op==GET for e in v)}
        ctr['attempts'] = len(attempts)
        for who,sid,seq in transcripts(db,root,name):
            k = who,sid
            check(k not in seen)
            seen.add(k)
            events = logs.get(k,())
            for op,a,i in first(who,sid,seq,events):
                ctr[op] += 1
                if op==GET:
                    readers.append(a)
                    if score:
                        y[hashed(k)] = evaluate(a,seq,events,i)
                else:
                    outside.append((op,a,events,i))
    by_key = external_index(outside)
    samples = {}
    for a in readers:
        k = a.who,a.sid
        v = fold(a,logs[k],by_key)
        samples[hashed(k)] = (a.at,hashed(a.who),a.card,v)
        ctr['prior'] += v[2]
        ctr['invite'] += v[3]
    ctr['not_bound'] = len(attempts)-len(samples)
    check(len(samples)==len(readers) and ctr['not_bound']>=0)
    return samples,ctr,y


def keys(v):
    return [(),v[:2],v[:3],v,v[2:3]]


class Fitted:
    def __init__(self):
        self.data = [defaultdict(lambda:[0,0]) for _ in RULES]

    def train(self,v,y):
        for cells,key in zip(self.data,keys(v),strict=True):
            cells[key][0] += 1
            cells[key][1] += y

    def forecast(self,v):
        probs = []
        for j,(cells,key) in enumerate(zip(self.data,keys(v),strict=True)):
            if key in cells:
                n,s = cells[key]
                probs.append((s+1)/(n+2))
            else:
                check(j>0)
                probs.append(probs[0 if j==4 else j-1])
        return probs


def model(root):
    train,counts,outcomes = scans(root,NAMES[0],True)
    fit = Fitted()
    for k,(_,_,_,v) in train.items():
        y = outcomes[k]
        counts['out_'+str(y)] += 1
        if type(y) is int:
            fit.train(v,y)
    check(counts['out_1'] and counts['out_0'])
    return fit,counts


def pins():
    return {f:hashed((HERE/f).read_text('utf8')) for f in
            ('PLAN324.md','capture324.py','score324.py','probe324.py','capture320b.py')}


def local_path(root,name):
    return root/'v324'/(name+'.jsonl')


def run(root):
    code = pins()
    fit,training = model(root)
    seals = {}
    print('development',training,flush=True)
    for name in NAMES[1:]:
        data,stats,y = scans(root,name,False)
        check(not y)
        p = local_path(root,name)
        p.parent.mkdir(exist_ok=True)
        raw = b''.join(encoded([k,*data[k],fit.forecast(data[k][-1])])+b'\n' for k in sorted(data))
        if p.exists():
            check(p.read_bytes()==raw)
        else:
            with p.open('xb') as f:
                f.write(raw)
        seals[name] = dict(counts=stats,sha256=digest(p))
        print(name,stats,flush=True)
    check(pins()==code)
    summary = dict(pins=code,manifest=digest(MOLE/'upstream_manifest.json'),
                   forecasts=seals,training=training)
    if SEAL.exists():
        check(json.loads(SEAL.read_bytes())==summary)
    else:
        with SEAL.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(summary,indent=2,sort_keys=True),file=f)


if __name__=='__main__':
    run(Path(sys.argv[1]))
