"""352B. Predict which revision will be read, without its response. No raw export."""
from collections import Counter
import json
from pathlib import Path
import sys
import time
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture324 as t

ROOT = HERE.parents[2]/'.mole302'
OUT = Path('G:/dissertation/Lab02/series352')
SEAL = HERE/'seal352b.json'
LIST = 'gitlab.list_mrs'
READ = 'gitlab.get_mr'


def request(seq):
    # Extract the first invocation from the command, even without a receipt.
    for j,m in enumerate(seq):
        if m['role'] != 'assistant' or not m['calls']:
            continue
        batch = t.parse(m['calls'])
        if type(batch) is not list:
            return None
        for c in batch:
            if c['function']['name'] == READ:
                args = c['function']['arguments']
                if type(args) is str:
                    args = t.parse(args)
                if len(batch) == 1 and type(args) is dict:
                    return j,args
                return None


def lists(seq, stop):
    # No receipt at or after the read is visible to this procedure.
    rows = []
    for j,op,args,data in t.groups(seq[:stop]):
        if op != LIST:
            continue
        tag = 'unlinked'
        if t.single(seq[j]) and type(args) is dict:
            if type(data) is list:
                tag = 'full'
            else:
                raw = (seq[j+1]['output'] or '').strip()
                tag = 'cut' if raw.startswith('[') and not raw.endswith(']') else 'nonlist'
        rows.append((tag,args,data))
    return rows


def bind(rows, history, target):
    project, number = target.args['project'], str(target.args['mr_iid'])
    if len(rows) != len(history):
        return 'unlinked',None
    if not rows:
        return 'absent',None
    signatures = set()
    revisions = set()
    prev = None
    for (tag,args,data),event in zip(rows, history, strict=True):
        sig = t.canonical(args)
        if (tag == 'unlinked' or not sig or sig in signatures
                or sig != t.canonical(event.args)):
            return 'unlinked',None
        signatures.add(sig)
        if not t.before(event,target) or (prev and not t.before(prev,event)):
            return 'clock',None
        prev = event
        if args.get('project') not in (None,project):
            continue
        if event.code != 0:
            return 'failed',None
        if tag != 'full':
            return tag,None
        for item in data:
            if type(item) is not dict or type(item.get('iid')) is not int:
                return 'invalid',None
            if str(item['iid']) != number:
                continue
            key = t.resource(item)
            if not key:
                return 'invalid',None
            if key[0] == project:
                revisions.add(key)
    if not revisions:
        return 'no_match',None
    return ('unique',revisions.pop()) if len(revisions)==1 else ('conflict',None)


def extract(seq, events, i):
    e = events[i]
    req = request(seq)
    if not req or not t.unique(events,i):
        return 'unlinked',None,{}
    j,args = req
    if (not args.get('project') or not args.get('mr_iid')
            or t.canonical(args)!=t.canonical(e.args)):
        return 'unlinked',None,{}
    rows = lists(seq,j)
    history = [a for a in events[:i] if a.op=='list_mrs']
    return *bind(rows,history,e),Counter(r[0] for r in rows)


def transcripts(db,name):
    for path in t.local(ROOT,name,'transcripts'):
        cur = db.execute("""select account,task_id,list_transform(messages,
          m->struct_pack(role:=m.role,calls:=if(contains(m.tool_calls,'gitlab.'),m.tool_calls,null),
          any_call:=m.role='assistant' and length(m.tool_calls)>2,op:=m.name,token:=m.tool_call_id,
          output:=if(m.role='tool' and m.name in ('gitlab.list_mrs','gitlab.approve_mr'),
          m.content,NULL))) from read_parquet(?) where
          list_has_any(list_transform(messages,m->m.name),
              ['gitlab.list_mrs','gitlab.approve_mr','gitlab.get_mr'])
          or list_contains(list_transform(messages,m->contains(m.tool_calls,'gitlab.get_mr')),true)""",[path])
        while rows := cur.fetchmany(64):
            yield from rows
            time.sleep(.025)


def connect():
    db = t.duckdb.connect(config={'threads':1,'temp_directory':''})
    db.execute('SET enable_progress_bar=false')
    return db


def collect(name):
    with connect() as db:
        logs = t.service(db,ROOT,name,False)
        readers = {}
        for k,events in logs.items():
            i = t.indexof(events,t.GET)
            if i is not None:
                events[i] = events[i]._replace(code=None)
                readers[k] = (i,'no_client',None,{})
        outside,seen = [],set()
        for who,sid,seq in transcripts(db,name):
            k = who,sid
            t.check(k not in seen)
            seen.add(k)
            events = logs.get(k,())
            if k in readers:
                i = readers[k][0]
                readers[k] = (i,*extract(seq,events,i))
            for op,a,i in t.first(who,sid,seq,events):
                t.check(op==t.APPROVE)
                outside.append((op,a,events,i))
    ext = t.external_index(outside)
    samples = {}
    counts = Counter()
    for k,(i,tag,key,detail) in readers.items():
        events = logs[k]
        e = events[i]
        project = (e.args or {}).get('project')
        a = t.Card(*k,e.at,e.ts,key or (project,None,None),None,None,())
        f,m,p,_ = t.fold(a,events,ext)
        samples[t.hashed(k)] = (tag,t.hashed(key) if key else None,p if key else None,f,m,detail)
        counts[tag] += 1
    t.check(len(samples)==len(readers))
    print(name,len(samples),counts,flush=True)
    return samples


def pins():
    return dict(base=t.pins(),manifest=t.digest(t.MOLE/'upstream_manifest.json'),
                files={x:t.hashed((HERE/x).read_text('utf8')) for x in
                       ('PLAN352.md','capture352b.py','score352b.py','seal324.json','scores324.json')})


def dest(name):
    return OUT/(name+'_early.z')


def save(file,raw):
    if file.exists():
        t.check(file.read_bytes()==raw)
    else:
        with file.open('xb') as f:
            f.write(raw)


def run():
    t.check(OUT.is_dir() and ROOT.resolve().drive.upper()=='G:')
    seal = dict(inputs=pins(),files={})
    for name in t.NAMES[1:]:
        data = collect(name)
        raw = zlib.compress(t.encoded(data))
        save(dest(name),raw)
        seal['files'][name] = dict(n=len(data),sha256=t.digest(dest(name)))
    t.check(pins()==seal['inputs'])
    save(SEAL,(json.dumps(seal,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    run()
