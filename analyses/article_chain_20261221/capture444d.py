"""Learn compatible histories from earlier serial returns, including unobserved completions."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture402 as c
from capture442b import setup, notice, digest, commit, require
from capture403 import records
from phase_interrupted444 import Interrupted

from phase_projection444 import Project

NAMES = ('shortened','preserve','support','mode','cut','entire','server')
VIEWS = ('full','all_hidden')


def training():
    model = Project()
    audit = Counter()
    for name,_,row,rec in c.inputs(True):
        require(name in ('r04','r05'))
        for role in c.ref.ACTORS:
            known = [r for r in rec['rows'] if r[5]==role]
            returns = sorted(x['time_s'] for x in row['clients'] if x['actor']==role)
            history, prev = (), 0
            for r in known:
                done = bisect_right(returns,r[7])
                require(done>=prev)
                history = (history + (None,)*(done-prev))[-3:]
                op = c.a.operation(r)
                model.add(history,op,r[6])
                audit['training'] += 1
                audit['partial_training'] += int(None in history)
                history = (history+((op,r[4]),))[-3:]
                prev = done+1
    require(audit['training']==37936)
    return model,audit


def trace(row, rec, model, projection):
    events = sorted((e['received_s'],e) for e in c.calls(row).values())
    times = [t for t,_ in events]
    require(len(times)==len(set(times)))
    by_time = dict(events)
    outputs = []
    audit = Counter()
    for role in c.ref.ACTORS:
        known = [r for r in rec['rows'] if r[5]==role]
        returns = sorted(x['time_s'] for x in row['clients'] if x['actor']==role)
        cursors = [model.cursor(),model.cursor()]
        prev = 0
        out = []
        prefix = ''
        codes = ()
        for index, r in enumerate(known):
            t = r[7]
            op = c.a.operation(r)
            done = bisect_right(returns,t)
            require(done>=prev)
            for j in range(prev,done):
                start = bisect_right(times,returns[j-1]) if j else 0
                end = bisect_right(times,returns[j])
                candidates = [e for _,e in events[start:end]]
                require(candidates and returns[j]<t)
                for k, cursor in enumerate(cursors):
                    possible = [(c.operation(e), None if k else e['status'],notice(row,e))
                                for e in candidates]
                    cursor.finish(j,candidates=possible)
                audit['missing'] += 1
            prev = done+1
            pair = []
            for k, cursor in enumerate(cursors):
                proposals = projection.answers(cursor,op)
                pair.append(proposals)
            focus = not row['mutations'] and op=='G' and prefix=='DGC' and codes[:2]==(200,200)
            out.append((bool(cursors[0].damage), focus, pair))
            # Only used at a later query on this same serial line.
            e = by_time[t]
            require(c.operation(e)==op and e['status']==r[4])
            prefix = prefix[-2:]+op
            codes = codes[-2:]+(r[4],)
            for k,cursor in enumerate(cursors):
                obs = (op,None if k else r[4],notice(row,e))
                cursor.finish(done,obs)
        outputs.append(out)
    return outputs,audit


def assess(pins,blocks):
    truth = {(src, key): labels for src, key, labels in records(True)}
    groups = {}
    visited = 0
    for pin, block in zip(pins,blocks,strict=True):
        src, key, out = json.loads(zlib.decompress(block))
        require(pin == digest((src,key,out)))
        labels = truth.pop((src,key))
        for side, (line, phases) in enumerate(zip(out,labels,strict=True)):
            last = None
            for (gap,focus,pair),q in zip(line,phases,strict=True):
                require(side or q==0)
                hit = 1<<q
                visited += 1
                keys = ['all','q'+str(q)]
                if not side:
                    keys += ['routine']
                if last is not None and last!=q:
                    keys += ['switch','to_q'+str(q)]
                if gap:
                    keys += ['gap','gap_q'+str(q)]
                    if not side:
                        keys += ['gap_routine']
                if focus:
                    keys += ['DGC','DGC_q'+str(q)]
                    if not side:
                        keys += ['DGC_routine']
                last = q
                for view, masks in zip(VIEWS,pair,strict=True):
                    for target in (src,'total'):
                        dst = groups.setdefault(target,{}).setdefault(view,{})
                        for name in keys:
                            bucket = dst.get(name)
                            if bucket is None:
                                bucket = dst[name] = dict(n=0,h=[0]*len(NAMES),e=[0]*len(NAMES))
                            bucket['n'] += 1
                            for j,m in enumerate(masks):
                                bucket['h'][j] += m==hit
                                bucket['e'][j] += not m&hit
    require(not truth and visited==202466)
    old = json.loads((HERE/'results444c.json').read_bytes())['groups']
    for src,views in groups.items():
        for view,rows in views.items():
            for name,b in rows.items():
                ref = old[src][view][name]
                require(b['n']==ref['n'] and b['h'][:2]==ref['h'][:2] and b['e'][:2]==ref['e'][:2])
                b['passes'] = [5*h>=4*b['n'] and 20*e<=b['n'] for h,e in zip(b['h'],b['e'])]
    return groups


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    obs = Interrupted(setup()[0])
    blocks, pins = [],[]
    projection, totals = training()
    for src,_,row,rec in c.inputs(False):
        rows, audit = trace(row,rec,obs,projection)
        totals.update(audit)
        data = (src,rec['id'],rows)
        pins.append(digest(data))
        blocks.append(zlib.compress(json.dumps(data,separators=(',',':')).encode(),1))
        if sys.argv[1]=='--smoke' and len(pins)==5:
            print(totals)
            return
    require(len(pins)==276)
    target = HERE/'results444d.json'
    if sys.argv[1]=='--collect':
        require(not target.exists())
        seal = commit(pins,dict(methods=list(NAMES),checks=dict(totals)),'seal444d.json')
    else:
        seal = json.loads((HERE/'seal444d.json').read_bytes())
        require(seal['observations']==digest(pins) and totals==seal['checks'])
    doc = dict(seal=seal, groups=assess(pins,blocks))
    if sys.argv[1]=='--collect':
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    require(doc==json.loads(target.read_bytes()))
    print(totals,doc['groups']['total']['all_hidden']['gap'])


if __name__=='__main__':
    main()
