"""Audit local deliveries from raw archives with no fitting and fixed thresholds."""
from bisect import bisect_left,bisect_right
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure89
from measure89 import (data,read,sha,check,HERE,MODES,METHODS,PIN,DENSE,load,
                       RiskStream,infer,transform,slices,SOURCES,threadpool_limits)
from cadence85 import timeline,ns,write,PROFILES,LIMIT,changes
from delay88 import summarize
from recovery88 import describe
from phase_replay.order_check import match


def reference(row):
    starts = [a for a,_,_ in row['segments']]
    for t in row['arrivals']:
        if t>=row['cuts'][-1]:
            yield None
        else:
            yield row['segments'][bisect_right(starts,t)-1][1]


def anchors(row):
    return {**row,**{k:row[k][::4] for k in ('cuts','labels','calls','arrivals','service','stops','waits','original')}}


def paired(items):
    # Row and column order: timely/correct, wrong, unknown, correct but late (cut only).
    cut = [[0]*4 for _ in range(4)]
    use = [[0]*3 for _ in range(3)]
    def outcome(c,q,late=False):
        if c==6:
            return 2
        if c!=q:
            return 1
        return 3 if late else 0
    for row in items:
        for i,q in enumerate(reference(row)):
            a,b = row['original'][i],row['calls'][i]
            t = row['arrivals'][i]
            late = t>=row['stops'][i] or t>row['cuts'][i]+LIMIT
            y = row['labels'][i]
            cut[outcome(a,y,late)][outcome(b,y,late)] += 1
            if q is not None:
                use[outcome(a,q)][outcome(b,q)] += 1
    return dict(cut=cut,at_use=use)


def reliability(values):
    bins = [[0,0,0.] for _ in range(10)]
    brier = 0.
    for p,correct in values:
        check(0<=p<=1 and type(correct) is bool,'invalid probability')
        b = bins[min(int(p*10),9)]
        b[0] += 1
        b[1] += int(correct)
        b[2] += p
        brier += (p-correct)**2
    n = sum(b[0] for b in bins)
    return dict(n=n,correct=sum(b[1] for b in bins),bins=bins,
                brier=brier/n if n else None,
                ece=sum(abs(k-s) for count,k,s in bins)/n if n else None)


def scores(items,stride):
    return reliability((r['probs'][i],r['leaders'][i]==q)
                       for r in items for i,q in enumerate(reference(r))
                       if q is not None and i%stride==0 and r['leaders'][i] is not None)


def transition_items(r):
    # Latest answer delivered before the next change, no more than 250 ms later.
    # Require evidence that both occurred in this phase and arrived before that cut
    # for the supplemental count. No such restriction on the primary denominator.
    times = r['arrivals']
    for info,(_,old,_),(t,q,b) in zip(changes(r),r['segments'][:-1],r['segments'][1:],strict=True):
        i = min(bisect_left(times,b),bisect_right(times,t+LIMIT))-1
        call = r['calls'][i] if i>=0 and r['cuts'][i]>t else 7
        check(info['latest']==(call==q),'inconsistent deadline')
        seen = False
        if call!=7:
            left = bisect_left(r['received'],t)
            right = bisect_left(r['received'],r['cuts'][i])
            seen = any(x>=t for x in r['occurred'][left:right])
        yield old,q,call,seen,info['held'],info['hit'],info['paired_latest']


def macro_f1(cm):
    """Unknown counts as a missed truth, never a seventh reference class."""
    denominators = [sum(row)+sum(c[q] for c in cm) for q,row in enumerate(cm)]
    return sum(2*row[q]/n if n else 0. for q,(row,n) in enumerate(zip(cm,denominators)))/6


def report(items):
    anchor = [anchors(r) for r in items]
    stats = summarize(anchor)
    stats.pop('changes')
    for k in ('cut','at_use'):
        stats[k]['macro_f1'] = macro_f1(stats[k]['confusion'])
    edges = [e for r in items for e in transition_items(r)]
    trans = dict(all=describe(edges),back=describe([x for x in edges if x[1]==0]),
                 q1_q2=describe([x for x in edges if x[:2]==(1,2)]),
                 by_destination=[describe([x for x in edges if x[1]==q]) for q in range(6)])
    pairs = paired(anchor)
    check(sum(v[0] for v in pairs['cut'])==sum(stats['cut']['timely']) and
          sum(v[0] for v in pairs['at_use'])==stats['at_use']['correct'],'paired denominators')
    return dict(**stats,paired=pairs,transitions=trans,
                confidence_at_use=scores(items,4),dense_confidence_at_use=scores(items,1),
                dense_service=summarize(items)['cut'])


def reconstruct(archive,mode,log):
    check(log['selection']==PIN and log['mode']==mode and log['methods']==list(METHODS)
          and log['script']==sha(Path(measure89.__file__)),'trace settings')
    head,models = load(PIN)
    state = RiskStream(head)
    groups = {p:{m:[] for m in METHODS} for p in ('r05_test',*PROFILES)}
    prior = read(HERE/'relative88_trace.json')['runs'] if mode=='clean' else []
    for n,(r,(rid,obs)) in enumerate(zip(archive,log['runs'],strict=True)):
        check(rid==r['run_id'],'misaligned record')
        events,grid,factor = transform(r,mode)
        check(grid==DENSE and factor==1.,'unexpected grid')
        leaders,prob = [],[]
        key = ('independent',str(n))
        for (t,batch),(lag,*calls) in zip(slices(events,grid),obs,strict=True):
            actual,lead,values = infer(state,models,key,t,batch,SOURCES)
            check(actual==calls,'call differs from raw replay')
            leaders.append(lead)
            prob.append(values)
        state.close(key)
        if prior and n>=36:
            uid,original = prior[n-36]
            check(uid==rid and [b for a,b in original]==[v[1] for v in obs],'baseline calls')
        group = groups['r05_test' if n<36 else r['profile']]
        received = [ns(e['received_s']) for e in events]
        occurred = [ns(e['occurred_s']) for e in events]
        original = [v[1] for v in obs]
        row = timeline(r,DENSE,[(v[0],v[1]) for v in obs])
        row.update(received=received,occurred=occurred,leaders=leaders,original=original)
        for j,m in enumerate(METHODS):
            group[m].append(dict(row,calls=[v[j+1] for v in obs],probs=[v[j] for v in prob]))
    return groups


def review(archive,mode,path):
    groups = reconstruct(archive,mode,read(path))
    check(all(len(groups[k][m])==(36 if k=='r05_test' else 72)
              for k in groups for m in METHODS),'counts')
    baseline = read(HERE/'relative88_stress.json')
    history = dict(clean='intact',delay='late',loss='silent_loss')[mode]
    results = {p:{m:report(items) for m,items in group.items()} for p,group in groups.items()}
    for p in PROFILES:
        check(results[p]['relative']['cut']['confusion']==baseline[p][history]['confusion'],
              'anchor comparison with prior experiment')
    details = {}
    for m in METHODS:
        rec = report([r for p in PROFILES for r in groups[p][m]])
        rec['cut_passes'] = sum(len(results[p][m]['cut']['pass_both']) for p in PROFILES)
        rec['use_passes'] = sum(c['met'] for p in PROFILES for c in results[p][m]['at_use']['classes'])
        check(rec['transitions']['all']['n']==2594 and rec['transitions']['back']['n']==678,
              'transition counts')
        details[m] = rec
    return dict(selection=PIN,mode=mode,trace=sha(path),r05_test=results.pop('r05_test'),
                r06=details,profiles=results)


if __name__=='__main__':
    root,mode,*flags = sys.argv[1:]
    check(mode in MODES and flags in ([],['--write']),'mode')
    target = HERE/(mode+'89_result.json')
    with threadpool_limits(limits=1):
        result = review(data(Path(root)),mode,HERE/(mode+'89_trace.json'))
    if flags:
        write(target,result)
    else:
        match(result,read(target))
    for m,r in result['r06'].items():
        print(mode,m,r['cut_passes'],r['use_passes'],sum(r['cut']['timely']),
              r['at_use']['wrong'],r['transitions']['back']['latest'])
