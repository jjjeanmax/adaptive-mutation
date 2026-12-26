"""Passive onset audit. Read local prepared r08b JSON, publish only counts.

No training, predictions or changes to the archive. Occurrence of the pair
uses only the prior closed groups and the current intake. Labels and current
results are consulted separately after forming all pairs.
"""
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import sys
import switch175 as s

HERE = s.HERE
PHASES = tuple('q'+str(i) for i in range(6))


def check(ok):
    if not ok:
        raise ValueError('inconsistent record, clock or linkage')


def pairs(rows):
    """Emit (current, predecessors, eligible predecessors), irrespective of labels.

    The last group having output key equal to the current input key defines
    predecessors. No privileged order within it. Current output keys are
    consumed only after all pairs at that time have been fixed.
    """
    prior,retired = {},set()
    result = []
    last = -1
    for at,entries in groupby(enumerate(rows),lambda r:r[1]['received_s']):
        check(last<at)
        last = at
        group = list(entries)
        for k,r in group:
            key = r['server_session_before_id']
            check(key not in retired)
            if r['method']!='POST' or key not in prior:
                continue
            candidates = tuple(prior[key])
            eligible = tuple(j for j in candidates if rows[j]['method']=='GET'
                             and rows[j]['target']!=r['target'])
            if eligible:
                result.append((k,candidates,eligible))
        closed = defaultdict(list)
        for k,r in group:
            a,b = r['server_session_before_id'],r['server_session_after_id']
            if a!=b:
                check(b not in retired)
                retired.add(a)
            closed[b].append(k)
        prior.update(closed)
    return result


def shared(hist):
    mixed = [c for c in hist.values() if len(c)>1]
    return dict(cells=len(hist),mixed=len(mixed),
                q0=sum(c[0] for c in mixed),q2=sum(c[2] for c in mixed),
                min_errors=sum(sum(c.values())-max(c.values()) for c in mixed))


def timeline(records,field):
    times = [r[field] for r in records]
    return Counter(rows=len(times),equal=sum(a==b for a,b in zip(times,times[1:])),
                   backwards=sum(a>b for a,b in zip(times,times[1:])))


def unique(records):
    data = {x['request_id']:x for x in records}
    check(len(data)==len(records))
    return data


def order(stamp,at):
    return 'earlier' if stamp<at else 'same' if stamp==at else 'later'


def keep(r):
    return r['server_session_before_id']==r['server_session_after_id']


def audit(root):
    paths = sorted((root/'private_runs').glob('*.json'))
    raw = [f.read_bytes() for f in paths]
    check(len(raw)==12 and sha256(b''.join(sha256(row).digest() for row in raw)).hexdigest()==s.b.ARCHIVE)
    clocks, current, previous, context = (defaultdict(Counter) for _ in range(4))
    hist = defaultdict(lambda:defaultdict(Counter))
    counts = Counter()
    for source in raw:
        run = json.loads(source,parse_float=Decimal)
        check(run['clock']=='common_monotonic_in_one_process')
        events = run['events']
        calls = [e for e in events if e['source']=='http' and e['target']!='peer'
                 and e['received_s']<run['observation_end_s']]
        selected = pairs(calls)
        # Truth, current completions and all row identities below are audit only.
        checked,at,refs,edges = s.series(run)
        check(calls==checked and len({e['request_id'] for e in calls})==len(calls))
        rot = run['public_session_rotations']
        for k,records,field in (('events',events,'received_s'),('rotations',rot,'time_s'),
                                 ('truth',run['truth'],'time_s'),('clients',run['clients'],'time_s')):
            clocks[k].update(timeline(records,field))
        auth = unique([e for e in events if e['source']=='auth'])
        rotations = unique(rot)
        flow = [e for e in events if e['source']=='flow']
        marked = {}
        tied = set()
        for old,new,t,ix in edges:
            if new!=2:
                continue
            check(old==1)
            first = next(k for k in ix if at[k]>t)
            check(first not in marked)
            marked[first] = t
            equal = [k for k in ix if at[k]==t]
            counts['transitions'] += 1
            counts['registrations_'+str(len(equal))] += 1
            tied.update(equal)
            key = calls[first]['server_session_before_id']
            for name,rows,stamp,link in (('auth',auth.values(),'received_s','server_session_after_id'),
                                          ('flow',flow,'received_s','server_session_after_id'),
                                          ('rotation',rot,'time_s','after_session_id')):
                counts[name+'_between'] += int(any(t<=e[stamp]<at[first] and e[link]==key for e in rows))
        counts['tied'] += len(tied)
        check(all(refs[k][3]=='same' and keep(calls[k]) and calls[k]['method']=='GET' for k in tied))
        for e,ref in zip(calls,refs,strict=True):
            current[PHASES[ref[0]]].update(total=1,posts=int(e['method']=='POST'))
        seen,found = set(),set()
        for k,prior,different in selected:
            row = calls[k]
            q = refs[k][0]
            key = PHASES[q]
            check(q in (0,2) and (q==2)==(k in marked)==refs[k][2])
            check(not seen.intersection(prior))
            seen.update(prior)
            check(len(different)==1 and len(prior)<=2)
            check(all(at[j]==at[prior[0]]<at[k] and calls[j]['method']=='GET' and
                      calls[j]['server_session_after_id']==row['server_session_before_id'] for j in prior))
            if q==2:
                found.add(k)
                check(all(at[j]<=marked[k] for j in prior))
            same = int(keep(row))
            unanimous = int(len(prior)==len(different))
            current[key].update(any_previous=1,every_previous=unanimous,
                                retained=same,rotated=1-same,
                                every_retained=same*unanimous)
            for j in prior:
                p = previous['current_'+key]
                x = calls[j]
                p.update(total=1,retained=int(keep(x)),different=int(j in different),
                         at_transition=int(j in tied))
                p['label_'+PHASES[refs[j][0]]] += 1
                if j in different:
                    p['different_label_'+PHASES[refs[j][0]]] += 1
            request = row['request_id']
            for name,items,field,before,after in (
                ('auth',auth,'received_s','server_session_before_id','server_session_after_id'),
                ('rotation',rotations,'time_s','before_session_id','after_session_id')):
                match = items.get(request)
                if name=='rotation':
                    check((match is None)==bool(same))
                if match is not None:
                    check(match[before]==row['server_session_before_id']
                          and match[after]==row['server_session_after_id']
                          and match['target_scope_id']==row['target_scope_id'])
                pos = 'missing' if match is None else order(match[field],at[k])
                context[key][name+'_'+pos] += 1
            t0,t1 = at[prior[0]],at[k]
            gap = round(float(t1)*1e9)-round(float(t0)*1e9)
            check(gap==round(t1*1_000_000_000)-round(t0*1_000_000_000)>0)
            hist['multiplicity'][len(prior)][q]+=1
            hist['multiplicity_gap_ns'][len(prior),gap][q]+=1
            hist['multiplicity_gap_serialized'][len(prior),t1-t0][q]+=1
        check(set(marked)==found and tied<=seen)
    check(counts['transitions']==26 and counts['tied']==25)
    check(sum(v['total'] for v in current.values())==6088 and not any(v['backwards'] for v in clocks.values()))
    for v in current.values():
        for key in ('any_previous','every_previous','retained','rotated','every_retained'):
            v[key] += 0
        check(v['retained']+v['rotated']==v['any_previous'])
    return dict(archive=s.b.ARCHIVE,runs=len(paths),current=current,previous=previous,
                transition=counts,clocks=clocks,linked_audit=context,
                overlap={k:shared(v) for k,v in hist.items()},
                independent_validation=None,receipt_timing=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    text = json.dumps(audit(Path(sys.argv[1])),indent=2,sort_keys=True)+'\n'
    path = HERE/'edges176.json'
    if sys.argv[2:]:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    check(path.read_text(encoding='utf-8')==text)
    print(sha256(text.encode()).hexdigest())
