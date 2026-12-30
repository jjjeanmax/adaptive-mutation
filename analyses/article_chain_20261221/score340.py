"""Only after a separate immutable timing capture."""
from pathlib import Path
from collections import Counter, defaultdict
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score327 as s
import live340 as live
import live330u as previous_time
from live340 import cap, check, digest, ARMS

import live330t as past
from score330t import summarize, bounds, TIMED

DEST = HERE/'scores340.json'

PREVIOUS = 'ce5268f2de02630c25898d12e3d46bc00873524527f1f4169ebbe13ef5744364'


def audit(root,pin):
    measured = live.load(pin)
    truth,history = bounds(root)
    earlier = past.load(PREVIOUS)
    prev = previous_time.load("fbb096237fa1488c1ac36faee720fa62712a5cb3915e2476dba86123fb17958d")
    saved = json.loads(live.run.DEST.read_bytes())['runs']
    previous = json.loads(live.d.DEST.read_bytes())['runs']
    positions = live.cases()
    times,groups,totals,transitions = ({k:defaultdict(f) for k in ARMS}
                                        for f in (list,Counter,Counter,Counter))
    delta,paired = defaultdict(list),Counter()
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        spans,_ = s.tc.spans(rec,truth[i])
        common,table = {},{}
        for m,mode in enumerate(cap.MODES):
            for side in range(2):
                gap = positions.pop((i,m,side))
                key = f'{i}/{m}/{gap}'
                columns = live.masks(saved,previous,key)
                fork = saved[key][2][2]
                raw = [measured.pop((i,m,side,a)) for a in ARMS]
                rows,limit = {a:{} for a in ARMS},{}
                a = prev.pop((i,m,side,'union'))
                b = prev.pop((i,m,side,'deferred'))
                ref = earlier.pop((i,m,side,'union'))
                controls = earlier.pop((i,m,side,'expanded'))
                check(len(ref)==len(controls)==len(raw[0]))
                for j,(bound,x,y,old,new) in enumerate(zip(
                        history[i,mode],*raw,*columns,strict=True)):
                    check(x[:4]==y[:4] and x[14]==y[14] and x[14] in (0,1))
                    check(ref[j][:4]==controls[j][:4] and ref[j][11]==new==old)
                    check(a[j][:4]==b[j][:4] and b[j][11]==a[j][11]==old)
                    limit[j] = min(bound,*x[:4],*ref[j][:4],*a[j][:4])
                    common[j] = min(common.get(j,s.MAXIMUM),limit[j])
                    for arm,r,target in zip(ARMS,(x,y),(old,new)):
                        if j==gap:
                            times[arm]['gap_close'].append(r[10]-r[9])
                        if j==fork:
                            cost = rows[arm][gap][10]-rows[arm][gap][9]
                            times[arm]['fork_with_gap'].append(cost+r[8])
                            times[arm]['gap_before_fork'].append(cost)
                            times[arm]['fork'].append(r[8])
                        rows[arm][j] = s.validate(r,target,j==gap,r[14])
                        for name,t in (('registration',r[8]),('decision',r[5]-r[4]),
                                       ('receive',r[8]-r[5]),('update',r[10]-r[9]),
                                       ('current',min(r[:4])),('individual',limit[j])):
                            times[arm][name].append(t)
                    delta['all'].append(y[8]-x[8])
                    delta['fork_first' if (j+i+m+side)%2 else 'deferred_first'].append(y[8]-x[8])
                check(len(limit)==len(truth[i]))
                table[m,side] = rows,limit,fork
        for (m,side),(rows,limit,fork) in table.items():
            for j,(primary,ordered,first) in enumerate(truth[i]):
                for arm in ARMS:
                    times[arm]['common'].append(common[j])
                for view,q in (('primary',primary),('ordered',ordered)):
                    counts = []
                    for arm in ARMS:
                        value = s.metrics(rows[arm][j],q,limit[j],common[j])
                        groups[arm][view,m,i,side,q].update(value)
                        totals[arm][view].update(value)
                        totals[arm][view+'/'+str(q)].update(value)
                        if 0<=fork<=j:
                            totals[arm][view+'/after_fork'].update(value)
                        counts.append(value)
                    if view=='primary':
                        s.compare(paired,*counts,TIMED)
            for interval,q,deadline,points in spans:
                for which,seq in (('first',points[:1]),('any',points)):
                    for arm in ARMS:
                        scores = s.timing(seq,deadline,q,rows[arm],limit,common)
                        transitions[arm][which].update(scores)
                        transitions[arm][which+'/'+str(q)].update(scores)
    check(not prev and not earlier and not measured and not positions and digest(live.DEST)==pin)
    results = {}
    for arm in ARMS:
        check(len(groups[arm])==4704 and totals[arm]['primary']['n']==226478)
        check(transitions[arm]['first']['n']==5194)
        results[arm] = dict(modes=summarize(groups[arm]),totals=totals[arm],
            transitions=transitions[arm],ns={k:s.stats(v) for k,v in times[arm].items()})
    return dict(records=pin,arms=results,gains=paired,
                delta_ns={k:s.stats(v) for k,v in delta.items()},code=digest(Path(__file__)))


if __name__=='__main__':
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
