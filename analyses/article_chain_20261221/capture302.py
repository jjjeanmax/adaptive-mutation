"""Frozen session-purpose experiment. No test reference is read here."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
import duckdb
from metadata302 import NAMES, HERE, LAB, M, project, must, u

sys.path.insert(0,str(LAB))
from phase_resource_use import History, Event, Contrast

SEAL = HERE/'forecasts302.json'
ARMS = ('operation','use','lost_operation','lost_use')


def encode(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()


def rows(src):
    with duckdb.connect() as con:
        con.execute('SET threads=3')
        cur = con.execute('SELECT * FROM read_parquet(?) ORDER BY ALL' if 'observed' not in src.name
                          else 'SELECT * FROM read_parquet(?) ORDER BY stamp,sid,actor,service,action,obj,arg,ok,dt',
                          [str(src)])
        while chunk := cur.fetchmany(8192):
            yield from chunk


def inputs(folder, name, counts):
    states = [History(), History()]
    src = project(folder,name,'observed')
    used = set()
    day = ''
    for block,(stamp,events) in enumerate(groupby(rows(src),lambda row:row[2]),1):
        chosen = []
        for raw in events:
            x = Event(*raw)
            counts['events'] += 1
            if x.read():
                counts['reads'] += 1
            if not x.obj or not x.arg:
                counts['missing'] += 1
                counts['missing_read'] += int(x.read())
                continue
            chosen.append(x)
        if not chosen:
            continue
        if chosen[0].day!=day:
            used.clear()
            day = chosen[0].day
        for obs in states:
            obs.begin(stamp,day)
        for x in chosen:
            must(x.day==day)
            args = x.session,x.actor,x.service,x.action,x.obj,x.arg
            both = [h.issue(*args) for h in states]
            if not x.read() or args in used:
                continue
            used.add(args)
            counts['n'] += 1
            counts['read_after_change'] += int(both[0][3]!=0)
            counts['previous_use'] += both[0][4]
            counts['change_and_use'] += int(both[0][3]!=0 and both[0][4])
            counts['change_by_other'] += int(both[0][3]==2)
            counts['change_other_and_use'] += int(both[0][3]==2 and both[0][4])
            yield ((stamp,day,*args), (both[0][:3],both[0],both[1][:3],both[1]))
        outcome = [x.ok for x in chosen]
        states[0].close(outcome)
        states[1].close(outcome,lost=(block%5==0))
        counts['groups'] += 1
        counts['hidden_groups'] += int(block%5==0)


def roster(path):
    out = {}
    for sid,actor,day,mode in rows(path):
        must(mode in ('benign','attack') and sid not in out)
        out[sid] = (actor,day,int(mode=='attack'))
    return out


def train(folder):
    gpt = NAMES[0]
    split = roster(project(folder,gpt,'reference'))
    counts = Counter()
    training = [defaultdict(lambda:[0,0]) for _ in range(2)]
    for (_,day,sid,actor,*_),keys in inputs(folder,gpt,counts):
        owner,d,y = split[sid]
        must(owner==actor and d==day)
        for table,k in zip(training,keys[:2],strict=True):
            table[k][y] += 1
    return training,counts


def capture(folder):
    tabs,counts = train(folder)
    models = [Contrast(t) for t in tabs]
    out = dict(training=counts,models=[[[list(k),*t[k]] for k in sorted(t)] for t in tabs],
               cut=[m.cut for m in models],arms=ARMS,files={},
               pins={p.name:u.digest(p) for p in (HERE/'PLAN302.md',Path(__file__),
                     HERE/'metadata302.py',LAB/'phase_resource_use.py',M/'upstream_manifest.json',
                     M/'daily_plan.json',M/'upstream.py')})
    for name in NAMES[1:]:
        cnt = Counter()
        target = folder/(name+'-calls.jsonl')
        with target.open('wb') as f:
            for meta,features in inputs(folder,name,cnt):
                predictions = [model.predict(key) for model,key in zip(models*2,features,strict=True)]
                f.write(encode((meta,features,predictions)))
        out['files'][name] = dict(counts=cnt,signature=u.digest(target))
        print(name,dict(cnt),flush=True)
    return encode(out)


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    raw = capture(Path(sys.argv[1]))
    if sys.argv[2:] == ['--write']:
        with SEAL.open('xb') as f:
            f.write(raw)
    must(SEAL.read_bytes()==raw)
    print(sha256(raw).hexdigest())
