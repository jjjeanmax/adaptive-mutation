"""Post-hoc sensitivity to delayed results. No response field in the query."""
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import shutil
import sys
import duckdb

from capture302 import Contrast, History, HERE, LAB, NAMES, SEAL, encode, must, project, roster, u
from score302 import PIN, summary

DEST = HERE/'starts302.json'
SQL = """SELECT stamp,dt,sid,actor,service,action,obj,arg FROM read_parquet(?)
         ORDER BY stamp,sid,actor,service,action,obj,arg,dt"""


def attempts(src):
    with duckdb.connect() as con:
        con.execute('SET threads=3')
        q = con.execute(SQL,[str(src)])
        while part := q.fetchmany(8192):
            yield from part


def inputs(folder, name):
    states = [History(), History()]
    day = ''
    seen = set()
    groups = groupby(attempts(project(folder,name,'observed')),lambda x:x[0])
    for i,(stamp,block) in enumerate(groups,1):
        chosen = [r for r in block if r[-2] and r[-1]]
        if not chosen:
            continue
        if chosen[0][1]!=day:
            day = chosen[0][1]
            seen.clear()
        for h in states:
            h.begin(stamp,day)
        for meta in chosen:
            must(meta[1]==day)
            args = meta[2:]
            full,loss = [h.issue(*args) for h in states]
            if args[3] in ('read_file','read_bytes') and args not in seen:
                seen.add(args)
                yield meta,(full[:3],full,loss[:3],loss)
        # Reuse the ledger with a mask of observed starts. Every attempt
        # qualifies, including failed writes and unsuccessful reads.
        observed = [True]*len(chosen)
        states[0].close(observed)
        states[1].close(observed,lost=(i%5==0))


def run(folder):
    must(u.digest(SEAL)==PIN)
    original = json.loads(SEAL.read_bytes())
    # Keep restricted intermediate files separate from the sealed traces.
    out = folder/'attempts302'
    out.mkdir(exist_ok=True)
    split = roster(project(folder,NAMES[0],'reference'))
    tables = [defaultdict(lambda:[0,0]) for _ in range(2)]
    for (_,day,sid,actor,*_),keys in inputs(folder,NAMES[0]):
        owner,when,y = split[sid]
        must((owner,when)==(actor,day))
        for t,k in zip(tables,keys[:2],strict=True):
            t[k][y] += 1
    bins = [[[list(k),*t[k]] for k in sorted(t)] for t in tables]
    must(bins[0]==original['models'][0])
    models = [Contrast(t) for t in tables]
    info = {}
    for name in NAMES[1:]:
        prev = folder/(name+'-calls.jsonl')
        must(u.digest(prev)==original['files'][name]['signature'])
        target = out/prev.name
        counts = Counter()
        with prev.open('rb') as old, target.open('wb') as f:
            for (meta,keys),line in zip(inputs(folder,name),old,strict=True):
                a,b,c = json.loads(line)
                must(list(meta)==a)
                pred = [m.predict(k) for m,k in zip(models*2,keys,strict=True)]
                for i in [0,2]:
                    must(list(keys[i])==b[i] and list(pred[i])==c[i])
                counts['n'] += 1
                counts['features_changed'] += int(list(keys[1])!=b[1])
                counts['signal_changed'] += int(pred[1][1]!=c[1][1])
                f.write(encode((meta,keys,pred)))
        info[name] = dict(counts=counts,signature=u.digest(target))
        print(name,dict(counts),flush=True)
    result = {}
    for name in NAMES[1:]:
        for part in ('reference','outcomes'):
            p = project(folder,name,part)
            for path in (p,p.with_suffix('.sum')):
                shutil.copyfile(path,out/path.name)
        s = summary(out,name,info[name])
        result[name] = s['exact']['result']
        print(name,result[name]['use'],flush=True)
    pins = {p.name:u.digest(p) for p in (HERE/'PLAN302C.md',Path(__file__),
            HERE/'capture302.py',HERE/'metadata302.py',HERE/'score302.py',
            HERE/'bound299c.py',LAB/'phase_resource_use.py')}
    return encode(dict(inputs=info,original=PIN,pins=pins,exact=result,
                       trained=bins[1],cut=[m.cut for m in models]))


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    raw = run(Path(sys.argv[1]))
    if sys.argv[2:]==['--write']:
        with DEST.open('xb') as f:
            f.write(raw)
    must(DEST.read_bytes()==raw)
    print(u.digest(DEST))
