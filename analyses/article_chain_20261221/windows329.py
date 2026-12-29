"""Post hoc paired analysis on the last five positions; the earlier four also block delivery."""
from collections import Counter,defaultdict
from statistics import median
import sys
import json
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit329t import t, PIN, check, digest

DEST = HERE/'windows329.json'


def compute():
    check(digest(t.DEST)==PIN)
    data = t.load(t.DEST)
    check(data['workers']==[digest(p) for p in t.TRACES])
    sources = [t.load(p) for p in t.TRACES]
    results = defaultdict(Counter)
    measurements = defaultdict(list)
    for i in range(900):
        if not data['rows'][6*i][3]:
            continue
        limits = {}
        variants = {}
        history = {}
        for j in range(6):
            index = 6*i+j
            n,p,_,flag,mode,_,batches = data['rows'][index]
            check(index==n and p==i and flag)
            log = {}
            for lane,source in enumerate(sources):
                sync,_,items = source[index]
                check(sync==index)
                for k,begin,math,end,_ in items:
                    log[k] = (lane,begin,math,end)
            limits[j] = {k:end-begin for k,(_,begin,_,end) in log.items()}
            if mode in (2,3):
                observed = {row[3]:row for batch in batches for row in batch[2]}
                history[t.CODES[mode]] = log,observed
        for arm,(log,observed) in history.items():
            success = 0
            pairs = {}
            for k in range(4,9):
                lane,start,math,end = log[k]
                ctrls = [limits[h][k] for h in (0,1,4,5)]
                deadline = min(end,start+min(250000000,*ctrls))
                _,side,_,idx,beg,received,issued,mask,registered = observed[k]
                check((side,idx,beg)==(lane,k,start))
                good = mask==1 and registered<deadline
                blocked = any(y!=lane and pos<k and stop>=deadline
                              for pos,(y,_,_,stop) in log.items())
                overlaps = any(y!=lane and begin<end and math<stop
                               for y,_,begin,stop in log.values())
                if arm=='shared' and blocked:
                    check(not good)
                pairs[k] = good,blocked,overlaps
                success += good
                for field,value in [('delivery',received-start),('total',registered-start),
                       ('processing',registered-received),('vs_off',end-start-(ctrls[0]+ctrls[3])/2),
                       ('vs_empty',end-start-(ctrls[1]+ctrls[2])/2)]:
                    measurements[arm+'/'+field].append(value)
            variants[arm] = pairs
            results[arm].update(schedules=1,all_five=success==5,strict=success)
        for k in range(4,9):
            old,b1,x1 = variants['shared'][k]
            new,b2,x2 = variants['split'][k]
            for label,valid in [('shared_blocked',b1),('neither_blocked',not b1 and not b2),
                                ('both_overlapped',x1 and x2),('all',True)]:
                if valid:
                    results[label].update(n=1,shared=old,split=new)
    primary = json.loads((HERE/'time329.json').read_bytes())
    for arm in history:
        check(results[arm]['schedules']==450)
        check(results[arm]['strict']==primary['conditions']['opened/'+arm]['correct_strict'])
    check(digest(t.DEST)==PIN)
    return dict(records=PIN,results=results,medians_ns={k:median(v) for k,v in measurements.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(t.cap.t.verify_or_write(DEST,compute(),len(sys.argv)==2))
