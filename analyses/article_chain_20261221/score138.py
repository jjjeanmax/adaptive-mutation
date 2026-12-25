"""Open client references only after replaying each pinned run's predictions."""
from bisect import bisect_right
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
import sys

import measure138 as m
from measure138 import check, digest, read, HERE, MODES, VIEWS, save
from phase_request_history import ALL, LIMIT
from score135 import clock, UNIT
from score130 import clock_summary

PIN = '6cecc3b37577f3d09edace07247d175df9eb002636707c5bca296ceb2531c3ef'


def reference(run):
    times = [clock(entry['time_s']) for entry in run['truth']]
    states = [entry['state'] for entry in run['truth']]
    check(times == sorted(set(times)) and times[0]==0 and all(q in range(6) for q in states))
    finish = clock(run['observation_end_s'])
    clients = {c['actual_response_binding']['request_id']:c for c in run['clients']}
    direct = [e for e in run['events'] if e['source']=='http' and e['target']!='peer']
    check(len(clients)==len(run['clients'])==len(direct))
    known = {}
    out = []
    for e in direct:
        c = clients.pop(e['request_id'])
        b = c['actual_response_binding']
        at, received = clock(e['received_s']), clock(c['time_s'])
        check(e['status']==c['status'] and at<=received)
        check(b['server_session_id']==e['server_session_after_id'] and
              b['prior_session_id']==e['server_session_before_id'])
        actor = c['actor']
        check(actor in ('legit','agent'))
        # This is checked separately by the labels side, never used to bind predictions.
        for key in (b['server_session_id'],b['prior_session_id']):
            check(known.setdefault(key,actor)==actor)
        if at>=finish:
            continue
        j = bisect_right(times,at)-1
        edge = at==times[j] and j>0
        q = states[j] if actor=='agent' else 0
        other = states[j-1] if actor=='agent' and edge else q
        end = min(received,finish,at+LIMIT*UNIT,times[j+1] if j+1<len(times) else finish)
        sig = tuple(e[k] for k in ('target','path','method','status','bytes'))
        out.append((at,end,actor,q,other,edge,states[j],j,sig,received))
    check(not clients)
    return out


def matching(ref, drop):
    cells = defaultdict(lambda:([],[]))
    for i,(_,_,actor,_,_,edge,state,j,sig,_) in enumerate(ref):
        if (drop and edge) or state==0 or sig[2:4]!=('GET',200):
            continue
        cells[state,j,sig][int(actor=='agent')].append(i)
    for (q,_,_),sides in cells.items():
        for left, right in zip(*sides):
            yield q,left,right


def tally(cell,mask,q,timely):
    right = (mask == 1 << q)
    cell['n'] += 1
    cell['right'] += int(right)
    cell['timely'] += int(right and timely)
    cell['unknown'] += int(mask==ALL)
    cell['excluded'] += int(not mask & (1 << q))
    check(cell['n']==cell['right']+cell['excluded']+cell['unknown'])
    return right


def reliability(hist):
    total = sum(hist.values())
    score = Fraction()
    support = bins = 0
    confidence = defaultdict(Counter)
    for (counts,q), n in hist.items():
        support += n*int(bool(counts))
        v = counts or (1,)*6
        size = sum(v)
        score += n*(1 + Fraction(sum(x*x for x in v),size*size) - Fraction(2*v[q],size))
        if v.count(max(v))==1:
            key = min(9,10*max(v)//size)
            confidence[key]['n'] += n
            confidence[key]['ok'] += n*int(v.index(max(v))==q)
            confidence[key]['sum'] += n*Fraction(max(v),size)
    rows = {}
    for k,row in confidence.items():
        bins += row['n']
        rows[k] = dict(n=row['n'],ok=row['ok'],mean=str(row['sum']/row['n']))
    return dict(n=total, support=support, brier=str(score/total), bins=rows, unique_peak=bins)


def report(root):
    check(digest(HERE/(m.TRACE+'.json'))==PIN)
    tape = read(m.TRACE)
    check(tape['weights']==m.MODEL_SHA and tape['archive']==m.PUBLIC_SHA
          and tape['code']==digest(Path(m.__file__)))
    model = m.weights()
    metrics = defaultdict(lambda:defaultdict(Counter))
    calibration = defaultdict(Counter)
    pairs = defaultdict(lambda:defaultdict(Counter))
    elapsed = defaultdict(list)
    totals = Counter()
    for i,(run,entry) in enumerate(zip(m.source(root),tape['runs'],strict=True)):
        rows = m.incoming(run)
        forecasts = {}
        for case in MODES:
            for view in VIEWS:
                name = case+'/'+view
                forecasts[name] = m.replay(rows,case,i,view,model,entry[name])[1]
        ref = reference(run)
        check(len(ref)==len(rows))
        totals['runs'] += 1
        totals['all_direct'] += len(run['clients'])
        totals['in_window'] += len(ref)
        totals['linked_rotations'] += sum(v[1]!=p[0] for _,v,p in rows)
        for t,_,actor,q,old,edge,state,j,sig,end in ref:
            totals['ties'] += int(t==end)
            totals['edge'] += int(edge)
            totals['edge_change'] += int(q!=old)
            totals[actor] += 1
        for name,answers in forecasts.items():
            kept = []
            for item,record,(ready,a) in zip(ref,rows,answers,strict=True):
                at,end,actor,q,other,edge,state,j,sig,_ = item
                t = record[0]
                check(abs(at-t*UNIT) <= UNIT//2 and ready>t)
                elapsed[name].append(ready-t)
                timely = at+(ready-t)*UNIT < end
                calibration[name][a.counts,q] += 1
                kind = str(q)
                groups = ['all','phase/'+kind,'client/'+actor,'run/'+str(i)+'/'+actor,
                          'run_phase/'+str(i)+'/'+kind,
                          'profile/'+run['profile']+'/'+kind,'mode/'+run['mode']+'/'+kind,
                          'cell/'+run['profile']+'/'+run['mode']+'/'+kind]
                if not edge:
                    groups.append('interior/'+kind)
                for k in groups:
                    tally(metrics[name][k],a.phases,q,timely)
                tally(metrics[name]['forced/'+kind],a.forced,q,timely)
                # A tied cut cannot certify timeliness in the preceding phase.
                tally(metrics[name]['left/'+str(other)],a.phases,other,timely and not edge)
                kept.append((a.phases==1<<q, timely, a.forced==1<<q))
            for drop in (False,True):
                for q,left,right in matching(ref,drop):
                    key = ('inner/' if drop else 'all/')+str(q)
                    c = pairs[name][key]
                    c['n'] += 1
                    (x,tx,fx),(y,ty,fy) = kept[left],kept[right]
                    c['both'] += int(x and y)
                    c['timely'] += int(x and y and tx and ty)
                    c['forced'] += int(fx and fy)
    check(totals['in_window']==6088 and totals['all_direct']==6107)
    passes = {}
    for name,groups in metrics.items():
        check(groups['all']['n']==sum(groups['phase/'+str(i)]['n'] for i in range(6))==6088)
        passes[name] = {}
        for k in ('right','timely'):
            passes[name][k] = [i for i in range(6) if
                               (row:=groups['phase/'+str(i)])['n']>0 and
                               5*row[k]>=4*row['n'] and 20*row['excluded']<=row['n']]
        print(name,dict(groups['all']),passes[name])
    return dict(capture=PIN,source=digest(Path(__file__)),population=totals,counts=metrics,
                pairs=pairs,passed=passes,run_time_ns={k:clock_summary(v) for k,v in elapsed.items()},
                quality={k:reliability(v) for k,v in calibration.items()})


if __name__ == '__main__':
    save('result138',report(Path(sys.argv[1])),sys.argv[2:])
