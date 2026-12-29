"""Only after a separate immutable timing capture."""
from pathlib import Path
from collections import Counter, defaultdict
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score327 as s
import live330t as live
from live330t import cap, check, digest, ARMS

DEST = HERE/'scores330t.json'
PRIOR = 'becd50a247197f26f5cc166a9a682750c55cd8292f235ca1517c6b79b1fcc9e4'
TIMED = ('correct','correct_in_250','upper','strict','common')


def bounds(root):
    truth,limits = s.controls(root)
    previous = s.previous()
    archive = s.base.sealed()[1]
    x325 = s.past325.sealed(s.past326.EARLIER)['python']
    x326 = s.past326.live.load('3971fcc44890879407daf7766a8f3fae74c53673b6dad0623e54335af99cc141')
    x327 = s.sealed(PRIOR)['fused']
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        direct = [e for e in rec['events'] if cap.p.direct(e)]
        visible = [j for j,e in enumerate(direct) if not (
            e['method']=='POST' and e['path']=='/session' and e['status']==200)]
        for mode in cap.MODES:
            key = i,mode
            past = dict(zip(visible,previous.pop(key),strict=True))
            for j,limit in enumerate(limits[key]):
                values = [limit]
                for data in (archive,x325,x326,x327):
                    values.extend(data[key][j][:4])
                if j in past:
                    values.extend(past[j][0][:4])
                limits[key][j] = min(values)
    check(not previous and len(limits)==196)
    return truth,limits


def summarize(groups):
    counts = {}
    for view in ('primary','ordered'):
        for method in TIMED:
            bad = [(m,i,k,q) for (v,m,i,k,q),g in groups.items() if v==view and
                   (5*g[method]<4*g['n'] or 20*max(g['excluded'],g['used_excluded'])>g['n'])]
            counts[view+'/'+method] = dict(modes=49-len({r[0] for r in bad}),
                trials=392-len({r[:3] for r in bad}),misses_by_phase=Counter(str(r[-1]) for r in bad))
    return counts


def audit(root,pin):
    measured = live.load(pin)
    truth,history = bounds(root)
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
                for j,(bound,x,y,old,new) in enumerate(zip(
                        history[i,mode],*raw,*columns,strict=True)):
                    check(x[:4]==y[:4] and x[14]==y[14] and x[14] in (0,1))
                    limit[j] = min(bound,*x[:4])
                    common[j] = min(common.get(j,s.MAXIMUM),limit[j])
                    for arm,r,target in zip(ARMS,(x,y),(old,new)):
                        rows[arm][j] = s.validate(r,target,j==gap,r[14])
                        for name,t in (('registration',r[8]),('decision',r[5]-r[4]),
                                       ('receive',r[8]-r[5]),('update',r[10]-r[9]),
                                       ('current',min(r[:4])),('individual',limit[j])):
                            times[arm][name].append(t)
                    delta['all'].append(y[8]-x[8])
                    delta['union_first' if (j+i+m+side)%2 else 'expanded_first'].append(y[8]-x[8])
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
    check(not measured and not positions and digest(live.DEST)==pin)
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
