"""Recompute the cost of a stricter, archived prediction condition on the sealed clocks."""
import sys
import json
from pathlib import Path
from collections import Counter,defaultdict
from statistics import median
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live329 as t
from live329 import check,digest

DEST = HERE/'audit329t.json'
PIN = '3624f7a3f128d0550d4b305a14493e2742b56488e72aa4020e1e42870504bca7'


def calculate():
    check(digest(t.DEST)==PIN and digest(t.a.DEST)==t.PIN)
    data = t.load(t.DEST)
    check(data['workers']==[digest(f) for f in t.TRACES])
    sources = [t.load(f) for f in t.TRACES]
    archive = json.loads(t.a.DEST.read_bytes())['controls']
    scored = json.loads((HERE/'time329.json').read_bytes())
    check(scored['pin']==PIN)
    groups = defaultdict(Counter)
    changes = defaultdict(list)
    for i in range(900):
        byarm = {}
        alltimes = []
        for j in range(6):
            ix = 6*i+j
            n,p,index,flag,mode,_,batches = data['rows'][ix]
            check(ix==n and p==i)
            intervals = {}
            for worker in sources:
                sid,start,log = worker[ix]
                check(sid==ix)
                for token,begin,math,end,value in log:
                    intervals[token] = (begin,math,end)
            alltimes.append(intervals)
            if mode not in (2,3):
                continue
            byarm[mode] = {}
            for _,_,batch in batches:
                for _,_,_,k,begin,enter,issue,mask,finish in batch:
                    check(intervals[k][0]==begin)
                    byarm[mode][k] = (mask,finish-begin,intervals[k][2]-begin)
        check(set(byarm)=={2,3})
        key = 'opened' if flag else 'missing'
        ref = archive[key][index]
        for k in range(9):
            check(byarm[2][k][0]==byarm[3][k][0])
        if not flag:
            continue
        placement = 'shared_first' if data['rows'][6*i+2][4]==2 else 'split_first'
        for k in range(4,9):
            limit = min(250000000,*(alltimes[h][k][2]-alltimes[h][k][0] for h in (0,1,4,5)))
            a,b = byarm[2][k],byarm[3][k]
            for arm,(mask,lat,own_end) in [('shared',a),('split',b)]:
                strict = lat < min(own_end,limit)
                same = mask==ref[k]
                for row in ('all','step_'+str(index%5),placement):
                    groups[arm+'/'+row].update(n=1,same=same,
                        correct_strict=mask==1 and strict,
                        concordant=mask==1 and strict and same,
                        agreed_correct=same and mask==1,discordant=not same,
                        archived_exclusion=not ref[k]&1)
                changes[arm].append(own_end-min(alltimes[h][k][2]-alltimes[h][k][0] for h in (0,5)))
    for arm in changes:
        x = groups[arm+'/all']
        check(x['n']==2250 and x['agreed_correct']==1993 and x['archived_exclusion']==1)
        check(x['correct_strict']==scored['conditions']['opened/'+arm]['correct_strict'])
    check(digest(t.DEST)==PIN)
    return dict(pin=PIN,by_condition=groups,median_extra_over_faster_no_send_ns={
        k:median(v) for k,v in changes.items()})


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(t.cap.t.verify_or_write(DEST,calculate(),len(sys.argv)==2))
