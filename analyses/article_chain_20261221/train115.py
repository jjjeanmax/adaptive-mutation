"""Count linked patterns on r05 TRAIN only. No estimator sees the reference."""
from bisect import bisect_left
from pathlib import Path
from random import Random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from measure115 import runs, transform, slices, GRID, STEP, attach, returns, require
from phase_linked_return import signal, WINDOW
from score109 import stats

def audit(root):
    keys = ('total','linked','unlinked','older')
    result = {'total':[0]*6}
    streams = 0
    for r in runs(root,'r05'):
        if r['split'].lower()!='train':
            continue
        streams += 1
        raw,_,_ = transform(r,'clean')
        events = attach(raw,[r],1.)
        batches = returns(r,Random(9))
        ts = [t['time_s'] for t in r['truth']]
        h, c = [], []
        for i,((cut,batch),aux) in enumerate(zip(slices(events,GRID),batches,strict=True)):
            end = (i+4)*STEP
            h.extend((round(e['occurred_s']*1e9),e['method'],e['status'],tuple(e['local_ref']))
                     for e in batch if e['source']=='http')
            c.extend(tuple(z[1:]) for z in aux['regular'])
            h = [z for z in h if z[0]>=end-WINDOW]
            c = [z for z in c if z[0]>=end-WINDOW]
            signals = {k:signal(h,c,end,linked=k!='unlinked',age=(4 if k=='older' else 2)*STEP)
                       for k in keys[1:]}
            q = r['truth'][bisect_left(ts,cut)-1]['state']
            result['total'][q] += 1
            for key,tag in signals.items():
                if tag:
                    result.setdefault(key+str(tag),[0]*6)[q] += 1
    require(streams==36 and sum(result['total'])==36*477,'train scope')
    return result

if __name__=='__main__':
    folder,*flags = sys.argv[1:]
    result = audit(Path(folder))
    print(result)
    stats.write('train115_result',result,flags)
