"""Passive prefix reconstruction. No outbound traffic or stored event traces."""
from collections import Counter
from bisect import bisect_right
from hashlib import file_digest
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from anonymous365 import ref, ROOT, safe, require
from calibration369 import a, digest
from channel368 import commit
from phase_request_frontier372 import Frontier, hazard, early


def raw(archive):
    file,pin,size = ref.ARCHIVES[archive]
    seen = set()
    with safe(ROOT/file).open('rb') as src:
        require(file_digest(src,'sha256').hexdigest()==pin)
        src.seek(0)
        with tarfile.open(fileobj=src,mode='r:gz') as arc:
            for m in arc:
                if not(m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                    continue
                row = json.load(arc.extractfile(m))
                require(row['run_id']==Path(m.name).stem and row['run_id'] not in seen)
                seen.add(row['run_id'])
                if archive=='r05' and row['split']!='train':
                    continue
                yield row
    require(len(seen)==size)


def confirmations(inputs,returns):
    """Emit the common symbol of all assignments at each causal return.

    States are pairs of pending (symbol,code), never the complete record.
    No assignment using a future status can disambiguate an earlier return.
    """
    series = [(t,None,op,code) for t,op,code in inputs]
    series.extend((t,k,None,code) for t,k,code in returns)
    series.sort(key=lambda z:z[0])
    require(all(x[0]<y[0] for x,y in zip(series,series[1:])))
    states = {(None,None)}
    for t,k,op,code in series:
        if k is None:
            states = {(slot,b) if j==0 else (a0,slot)
                      for a0,b in states for j,z in enumerate((a0,b)) if z is None
                      for slot in [(op,code)]}
        else:
            require(type(k) is int and k in (0,1))
            possible = [s for s in states if s[k] and s[k][1]==code]
            require(possible)
            common = {s[k][0] for s in possible}
            states = {(None,s[1]) if k==0 else (s[0],None) for s in possible}
            yield t,k,next(iter(common)) if len(common)==1 else None,code
        require(states)
    require(states=={(None,None)})


def view(row):
    inputs = []
    for e in ref.direct(row).values():
        op = a.operation((e['target'],e['method'],None,e['path']))
        inputs.append((e['received_s'],op,e['status']))
    replies = [(e['time_s'],ref.ACTORS.index(e['actor']),e['status'])
               for e in row['clients']]
    return inputs,replies


def candidates(events,loss):
    indices = [0,0]
    lanes = (Frontier(),Frontier())
    for t,k,op,code in events:
        absent = loss and indices[k]%32<4
        indices[k] += 1
        if lanes[k].reply(op,None if absent else code):
            yield t,k,lanes[k].depth


def fit():
    count = 0
    table = [[0,0] for _ in range(32)]
    for row in raw('r05'):
        count += 1
        truth = row['truth']
        stamps = [e['time_s'] for e in truth]
        for t,k,d in candidates(confirmations(*view(row)),False):
            if t+.001>=row['observation_end_s']:
                continue
            idx = bisect_right(stamps,t+.001)-1
            require(idx>=0)
            cell = table[min(d,32)-1]
            cell[0] += int(k==1 and truth[idx]['state']==2)
            cell[1] += 1
    require(count==36)
    return table


def capture(table):
    rows = []
    for row in raw('r06'):
        require(row['split']=='held_out_test')
        events = list(confirmations(*view(row)))
        record = []
        for loss in (False,True):
            forecasts = [(t,k,d,*hazard(table,d),early(table,d),early(table,d,broad=True))
                         for t,k,d in candidates(events,loss)]
            record.append(forecasts)
        rows.append((digest(row['run_id']),len(events),
                     sum(op is None for _,_,op,_ in events),record))
    require(len(rows)==216)
    return rows


if __name__=='__main__':
    table = fit()
    rows = capture(table)
    seal = commit(rows,dict(training=table,archives={k:v[1] for k,v in ref.ARCHIVES.items()}),
                  'seal372.json')
    from score372 import score
    result = score(rows,table,raw('r06'))
    with (HERE/'results372.json').open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(seal=seal,**result),f,sort_keys=True,indent=2)
        f.write('\n')
    print(result['summary']['full/1/all']['totals'])
