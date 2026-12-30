"""Post hoc diagnosis of new M failures in sealed 346. No online model."""
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import reduce
import json
from operator import or_
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit346 as audit
import clock132
from audit346 import check, source, fit, kind

PIN = '029a772645499ae5f00f56ccee946b88b72191f25ee2d41d38f3ae285a238a40'
START = '^'


def train(cases):
    check(len(cases)==672 and sum(map(len,cases))==167974)
    buckets = defaultdict(Counter)
    for j,trace in enumerate(cases):
        history = (START,)
        for op,status,q in trace:
            buckets[op][history,int(j>=144),q] += 1
            history = (symbol(op,status),)+history[:31]
    return buckets


def symbol(op, status):
    return op+('+' if status==200 else '-')


def votes(table, histories, correlated=False):
    """Compatibility means exact nonempty intersection with a training row.

    At fixed depth match either a whole suffix or a product of its columns.
    Never count a training position twice in either case.
    """
    available = table
    depth = 0
    for i,opts in enumerate(zip(*histories,strict=True)):
        if correlated:
            valid = {s[:i+1] for s in histories}
            new = {k:n for k,n in available.items() if k[0][:i+1] in valid}
        else:
            ok = set(opts)
            new = {k:n for k,n in available.items() if len(k[0])>i and k[0][i] in ok}
        if sum(new.values()) < 12:
            break
        depth += 1
        available = new
    counts = fit.np.zeros((2,6),dtype=int)
    for (_,src,q),n in available.items():
        counts[src,q] += n
    return int(fit.select(counts)), depth, counts.sum(axis=0).tolist()


def evidence(branches, http, lane):
    ids = {x[lane] for x in branches if x[2+lane] is None}
    check(ids)
    histories = {tuple(symbol(kind(http[i]),http[i]['status']) for i in seq)+
                 ((START,) if len(seq)<32 else ()) for seq in ids}
    return tuple(sorted(histories))


def replay(rec):
    # Track jointly feasible service indices. Prefix is truncated only after
    # 32 events in each lane. No merge between different paired histories.
    events = source.own.direct(rec)
    who = source.own.compatibility(events,rec['clients'])
    direct = sorted(events.items(),key=lambda x:x[1]['received_s'])
    http = [e for _,e in direct]
    times = [e['time_s'] for e in rec['truth']]
    inputs = [(e['received_s'],j,None) for j,e in enumerate(http)]
    inputs += [(c['time_s'],None,c) for c in rec['clients']]
    inputs.sort(key=lambda t:t[0])
    check(all(u[0]<v[0] for u,v in zip(inputs,inputs[1:])))
    states = {((),(),None,None)}
    for at,j,client in inputs:
        if at >= rec['observation_end_s']:
            break
        if j is None:
            line = source.own.ACTORS.index(client['actor'])
            states = {(a,b,x,None) if line else (a,b,None,y)
                      for a,b,x,y in states if (y if line else x) is not None
                      and http[y if line else x]['status']==client['status']}
        else:
            # The true lane is known only to scoring, exactly as in 346.
            actor = who[direct[j][0]][0]
            if actor in source.own.ACTORS:
                line = source.own.ACTORS.index(actor)
                step = bisect_right(times,at)-1
                q = line*rec['truth'][step]['state']
                yield j,http,states,line,q,step
            after = set()
            for a,b,x,y in states:
                if x is None:
                    after.add(((j,)+a[:31],b,j,y))
                if y is None:
                    after.add((a,(j,)+b[:31],x,j))
            states = after
        check(states)


def load():
    data = source.compact(source.ROOT/'forecast346.z',PIN)['records']
    source.own.ARCHIVES['r04'] = clock132.SCHEDULES['r04'][:3]
    for src in ('r04','r05','r06'):
        selected = [rec for rec in source.own.runs(source.ROOT,src)
                    if rec.get('split') not in ('validation','train')]
        for ri,(rec,store) in enumerate(zip(selected,data[src],strict=True)):
            last,stop,raw = store[0]
            check(stop is None and len(raw)==last*50)
            yield src,ri,rec,bytes.fromhex(raw)


def masks(raw, j, lane):
    offset = 25*j+5*lane
    return tuple(raw[offset:offset+5])


def grammar(history,op):
    """Conservative order-only superset of the old client's allowed actions."""
    allowed = {'^':'G','G':'O','O':'CDX','C':'GH','D':'GH','X':'GH',
               'H':'GJ','J':'GR','R':'G'}
    last = op
    for token in history:
        prev = token[0]
        if last not in allowed[prev]:
            return False
        last = prev
    return True


def past_only(seq):
    """Return true if at least one history still allows a routine caller."""
    return any(row[0]==START or grammar(row[1:],row[0][0]) for row in seq)


def signature(seq):
    return tuple(frozenset(v) for v in zip(*seq,strict=True))


def controls(comp,op,seq,depth):
    cols = signature(seq)
    prefixes = {h[:depth] for h in seq}
    out = Counter()
    for (other,q,m,side),n in comp[op].items():
        if q!=0:
            continue
        prefix = signature(other)
        if len(prefix)<depth or not all(a&b for a,b in zip(prefix,cols[:depth])):
            continue
        keys = []
        if any(all(v in col for v,col in zip(h,cols[:depth])) for h in other):
            keys.append('at_M')
        if any(h[:depth] in prefixes for h in other):
            keys.append('same_branch')
        if prefix[:depth]==cols[:depth]:
            keys.append('same_columns')
        if prefix[:depth+1]==cols[:depth+1]:
            keys.append('same_plus')
        if prefix==cols:
            keys.append('same_32')
        if {h[:depth] for h in other} == prefixes:
            keys.append('same_all')
        if not side==0:
            out['other_exact32'] += n*(m==1 and prefix==cols)
            out['other_exact_cols'] += n*(m==1 and prefix[:depth]==cols[:depth])
            out['other_exact_path'] += n*(m==1 and 'same_branch' in keys)
            continue
        for key in keys:
            out[key] += n
            out['exact_'+key] += n*(m==1)
    return out


def other_workflows(cases):
    """Post hoc negative control. Single, known line; existing 341M generator."""
    result = defaultdict(Counter)
    infer = fit.direct([(int(j>=144),s) for j,s in enumerate(cases)])
    for seed in fit.training.m.SEEDS:
        for name,group in fit.training.m.scenario(seed,'plan'):
            if not name.startswith('nine/'):
                continue
            result['total']['schedules'] += 1
            for trace,_ in group:
                token = (fit.START,)
                seq = (START,)
                for op,status,q in trace:
                    if op in 'GCDX':
                        mask,_ = infer(op, token)
                        flag = (mask==1 and not past_only((seq,)) and
                                (op!='G' or seq[0] in ('D+','C-','X-')))
                        result[f'q{q}'].update(n=1,M_exact0=int(mask==1),flag=int(flag))
                    token = ((op,status==200),)+token[:31]
                    seq = (symbol(op,status),)+seq[:31]
    return result


def analyze():
    cases = list(fit.training.training())
    table = train(cases)
    errors = []
    seen = Counter()
    comp = defaultdict(Counter)
    checks = Counter()
    phases = Counter()
    misses = Counter()
    panels = defaultdict(Counter)
    heldout = defaultdict(Counter)
    extra = Counter()
    baseline = Counter()
    guard = defaultdict(Counter)
    ends=defaultdict(Counter)
    last_registry=defaultdict(Counter)
    gsets=defaultdict(Counter)
    short=defaultdict(Counter)
    records = set()
    for src,ri,rec,raw in load():
        for j,http,states,line,q,step in replay(rec):
            op = kind(http[j])
            d,r,u,m,s = masks(raw,j,line)
            seen[q] += 1
            seq = evidence(states,http,line)
            allowed = any(grammar(h,op) for h in seq)
            if line==0:
                checks.update(legit=1,legal=int(allowed))
            if op in 'CDGX' and q==0:
                comp[op][seq,q,m,line] += 1
            if q==0 and line!=0:
                extra[op] += 1
            if q==1 and (m==1 and d&2):
                records.add((src,ri))
            if q==0 or q==1:
                baseline[f'q{q}_exact'] += int(m==1<<q)
                baseline[f'q{q}_exclude'] += int(not m & (1<<q))
            if q==1 and not (m&2):
                misses['all'] += 1
                misses['all_legal'] += allowed
            if m==1 and op in 'CDGX':
                phases['q'+str(q)+'_M'] += 1
                phases['q'+str(q)+'_blocked'] += not allowed
                phases['q'+str(q)+'_blocked_D1'] += not allowed and bool(d&2)
                if not allowed:
                    flag = f'q{q}/{op}'
                    guard['all'][flag] += 1
                    if d&2:
                        guard['with_D'][flag] += 1
                    if not past_only(seq):
                        guard['previous_only'][flag] += 1
                    if op=='G':
                        gsets[q][signature(seq)] += 1
                        last_registry[q][','.join(sorted(signature(seq)[0]))] += 1
                        ends[q][str(rec['truth'][step]['reason'])] += 1
                        for k in range(1,9):
                            if not past_only({h[:k] for h in seq}):
                                short[q][k] += 1
                    if not past_only(seq) and op in 'CDX':
                        checks['past_plus_non_registry'] += 1
                if not past_only(seq) and (op!='G' or signature(seq)[0] <= {'D+','C-','X-'}):
                    guard['strict_G'][f'q{q}/{op}']+=1
            if q != 1 or d&2 == 0 or m&2:
                continue
            check(m==1)
            trial = table[op]
            masked = votes(trial,seq)
            consistent = votes(trial,seq,True)
            branches = [votes(trial,[h]) for h in seq]
            check(masked[0]==m and reduce(or_,(s[0] for s in branches))==u)
            frame = rec['truth'][step]
            at = http[j]['received_s']
            preceding = sum(c['actor']==source.own.ACTORS[line] and
                            frame['time_s'] < c['time_s'] < at for c in rec['clients'])
            changes = [e for e in rec['mutations'] if frame['time_s'] < e['received_s'] < at]
            before = [t for t in rec['truth'][:step] if t['state']==0]
            restarted = len(before)>1
            check(frame['reason']=='begin_observation' and masked==consistent)
            check(sum(masked[2][2:])==0)
            depth=masked[1]
            failures = [i for i in range(1,33)
                        if not any(grammar(h[:i],op) for h in seq)]
            check(failures)
            min1=min((v[1] for v in branches if v[0]&2),default=None)
            panels['cases'][src]+=1
            panels['types'][op]+=1
            panels['sources'][str(d)]+=1
            panels['union'][str(u)]+=1
            panels['depth'][depth]+=1
            panels['support'][str(tuple(masked[2][:2]))]+=1
            panels['branch_count'][len(seq)]+=1
            panels['no_legal_at'][min(failures)] += 1
            panels['profile'].update(restarted=int(restarted),early=int(at-frame['time_s']<=.25),
                first=int(preceding==0),changed=int(bool(changes)),
                masked_one=int(masked[2][1]>0),
                strong_one_branch=int(any(v[0]==2 for v in branches)),
                shallow=int(min1 is not None and min1<depth),
                own_depth=int(min1 is not None and min1==depth),
                grammar_within_depth=int(min(failures)<=depth))
            errors.append((op,seq,depth,1000*(at-frame['time_s'])))
    for op,seq,depth,_ in errors:
        c = controls(comp,op,seq,depth)
        for key in ('exact_same_branch','exact_same_columns','exact_same_plus',
                    'exact_same_all','exact_same_32','other_exact_path',
                    'other_exact_cols','other_exact32'):
            heldout[key][c[key]]+=1
        if c['exact_same_branch']:
            panels['matching_types'][op] += 1
    check(len(errors)==14 and sum(seen.values())==202466)
    check('phase_request_paths' not in sys.modules)
    ages=[x[-1] for x in errors]
    same = {}
    for window in (1,2,3,4,5,6,8,12,16,24,32):
        sides=[]
        for q in (0,1):
            side = Counter()
            for h,n in gsets[q].items():
                side[h[:window]] += n
            sides.append(side)
        common = set(sides[0]) & set(sides[1])
        same[window]=[len(common),*(sum(x[h] for h in common) for x in sides)]
    return dict(events=seen,affected=len(records),profiles=panels,
                age_ms=[round(min(ages),3),round(max(ages),3)],controls=heldout,
                legit=checks,other_q0=extra,base=baseline,guard=guard,
                counts=phases,misses=misses,registry_overlap=same,
                origins=ends,first_violation=short,last_registry=last_registry,
                other_workflows=other_workflows(cases))


if __name__ == '__main__':
    print(json.dumps(analyze(),indent=2))
