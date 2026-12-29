"""Audit only sealed estimates. python -I -B score329d.py ROOT SHA [--write]."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture329c as prior
import capture329d as trial
from capture329c import cap, check, digest
from score329 import metadata, passes

DEST = HERE/'scores329d.json'
PIN = '2ed21c03360c681d7b4e12d864c60cccecad3b7ac44bc78537cf4b4b4d2a4aa6'
ARMS = tuple(f'{kind}{lag}' for lag in (0,5,30) for kind in ('strict','expanded'))
VIEWS = ('primary','ordered')
FIELDS = ('n','correct','excluded','uncertain','changed','lost','gained','saved',
          'new_exclusions','vs_isolate_changed','vs_isolate_lost','vs_isolate_gained',
          'vs_isolate_saved','vs_isolate_new_exclusions')


def sealed(pin):
    check(len(pin)==64 and digest(trial.DEST)==pin and digest(prior.DEST)==PIN)
    check(digest(prior.b.DEST)==prior.REFERENCE)
    old = json.loads(prior.DEST.read_bytes())
    base = json.loads(prior.b.DEST.read_bytes())
    new = json.loads(trial.DEST.read_bytes())
    check(old['pins']==prior.pins() and new['pins']==trial.pins() and new['base']==PIN)
    check(new['arms']==[[d,x] for d in (0,5,30) for x in (False,True)])
    check(old['base']==prior.REFERENCE and base['binary']==old['binary'])
    check(old['runs'].keys()==new['runs'].keys() and len(new['runs'])==938)
    check(len(cap.FULL)==4 and len(set(cap.MODES))==49 and cap.MODES[0]=='clean')
    runs = []
    for key,(packet,recovery) in new['runs'].items():
        i,m,j = map(int,key.split('/'))
        known, side, saved, stopped, _ = old['runs'][key]
        check(i in cap.FULL and 0<=m<len(cap.MODES) and side in (-1,0,1))
        check((not m or side>=0) and (side<0 or known))
        normal = cap.unpack(base['records'][f'{i}/{cap.MODES[m]}'])
        isolated = cap.unpack(saved)[1::2]
        data = cap.unpack(packet)
        n = len(normal)
        check(n==len(isolated) and 0<=j<n and len(data)==6*n and 1<=min(data)<=max(data)<=63)
        check(len(recovery)==6 and all(type(r) is int and (r==-1 or j<r<n) for r in recovery))
        check(normal[:j+1]==isolated[:j+1])
        for k,r in enumerate(recovery):
            until = r if r>=0 else n
            check(data[k::6][:until]==isolated[:until])
        runs.append((i,m,j,known,side,normal,isolated,data,recovery))
    return runs


def reference(root):
    """Use client results and rotation records only on the scoring side."""
    out = {}
    for i,(rec,item) in enumerate(zip(cap.a.ARCH.m.source(root),metadata(root),strict=True)):
        if i not in cap.FULL:
            continue
        refs,_,_,views = item
        direct = [e for e in rec['events'] if cap.p.direct(e)]
        clients = {c['actual_response_binding']['request_id']:c for c in rec['clients']}
        rotations = defaultdict(list)
        for z in rec['public_session_rotations']:
            rotations[z['request_id']].append(z)
        check(len(direct)==len(refs) and len(clients)==len(rec['clients']))
        arrivals = [cap.p.stamp(e) for e in direct]
        evidence = {}
        for j,e in enumerate(direct):
            if (e['method'],e['path'])!=('POST','/session'):
                continue
            token = e['request_id']
            client = clients[token]
            check(client['actor']==refs[j][2] and client['status']==e['status'])
            before, after = e['server_session_before_id'],e['server_session_after_id']
            available = cap.p.ns(client['time_s'])
            binding = client['actual_response_binding']
            check((binding['prior_session_id'],binding['server_session_id'])==(before,after))
            check(available>=arrivals[j] and e['target']==e['target_scope_id'])
            if client['status']==200:
                z, = rotations[token]
                check(z['target_scope_id']==e['target_scope_id'] and before!=after and
                      (z['before_session_id'],z['after_session_id'])==(before,after))
                available = max(available,cap.p.ns(z['time_s']))
            else:
                check(client['status']==401 and not rotations[token] and before==after)
            evidence[j] = client['status'],available
        out[i] = refs,views,arrivals,evidence
    check(set(out)==set(cap.FULL))
    return out


def evaluate(labels,normal,isolated,masks):
    # Per-phase integers, no averaging across missing or hard positions.
    totals = [[0]*len(FIELDS) for _ in range(6)]
    for q,b,c,x in zip(labels,normal,isolated,masks,strict=True):
        t = totals[q]
        bit = 1<<q
        hit = x==bit
        error = not x&bit
        t[0] += 1
        t[1] += hit
        t[2] += error
        t[3] += not hit and not error
        if b!=x:
            t[4] += 1
            t[5] += b==bit
            t[6] += hit
            t[7] += not b&bit and not error
            t[8] += bool(b&bit) and error
        if c!=x:
            t[9] += 1
            t[10] += c==bit
            t[11] += hit
            t[12] += not c&bit and not error
            t[13] += bool(c&bit) and error
    by_phase = [dict(zip(FIELDS,t)) for t in totals]
    ok = [passes(g) for g in by_phase]
    summary = Counter(traces=1,passed=int(all(ok)))
    for q,g in enumerate(by_phase):
        check(g['n']>0 and g['correct']+g['uncertain']+g['excluded']==g['n'])
        summary.update(g)
        summary[f'missed_phase_{q}'] = int(not ok[q])
    return by_phase,summary


def route(refs,at,known,normal,isolated,masks,start):
    owner = refs[at][2]
    g = Counter(n=1,recovered=int(start>=0),unrecovered=int(start<0))
    g['before_recovery_changed'] = 0
    g['neighbour_diff'] = g['neighbour_vs_isolate'] = 0
    g['damaged'] = g['after_recovery'] = g['unknown'] = 0
    g['first_available'] = 0
    for j in range(at+1,len(refs)):
        own = refs[j][2]==owner
        ready = 0<=start<=j
        if own:
            check(isolated[j]==63)
            if not g['damaged']:
                g['first_available'] = int(ready)
            g['damaged'] += 1
            g['before_recovery'] += not ready
            g['after_recovery'] += ready
            g['unknown'] += masks[j]==63
            g['unknown_after_recovery'] += ready and masks[j]==63
            g['damaged_diff'] += masks[j]!=normal[j]
            g['restored_exact'] += masks[j]==normal[j] and isolated[j]!=normal[j]
            g['recovered_diff'] += ready and masks[j]!=normal[j]
        else:
            g['neighbour'] += 1
            g['neighbour_diff'] += masks[j]!=normal[j]
            g['neighbour_vs_isolate'] += masks[j]!=isolated[j]
            if known:
                check(isolated[j]==normal[j])
        g['before_recovery_changed'] += not ready and masks[j]!=isolated[j]
    g['neighbour_changed'] = int(g['neighbour_diff']>0)
    g['with_later_own'] = int(g['damaged']>0)
    g['recovered_without_later_own'] = int(start>=0 and not g['after_recovery'])
    check(not g['before_recovery_changed'])
    return g



def audit(root,pin):
    runs = sealed(pin)
    records = reference(root)
    stats, routes, modes, per_case, phase = (defaultdict(Counter) for _ in range(5))
    visible = {}
    membership = set()
    faults = set()
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        for m,mode in enumerate(cap.MODES):
            stream = cap.stream(rec,i,mode)
            for j,event in enumerate(stream):
                grant,ordinary,drop = next(stream)
                if grant is not None:
                    check(j in records[i][3])
                    visible[i,m,j] = event[1].kind==cap.OPEN
    for i,m,at,known,side,normal,isolated,data,recovery in runs:
        refs,views,arrival,evidence = records[i]
        check(len(refs)==len(normal) and at in evidence)
        status,available = evidence[at]
        owner = refs[at][2]
        check(owner in ('agent','legit') and known==(len({r[2] for r in refs[:at+1]})==2))
        observed = visible[i,m,at]
        groups = []
        if m==0:
            check((i,at) not in faults)
            faults.add((i,at))
            groups.extend(('all_openings','two_known' if known else 'only_one_known',
                           'all_status_'+str(status)))
        if side>=0:
            check((i,m,side) not in membership)
            membership.add((i,m,side))
            groups.extend(('first_each','first_'+owner,'first_status_'+str(status),
                           'first_visible' if observed else 'first_hidden'))
        for arm,mask,start in [('base',normal,-1),('isolate',isolated,-1)]+[
                (arm,data[k::6],recovery[k]) for k,arm in enumerate(ARMS)]:
            if arm not in ('base','isolate'):
                lag = (0,5,30)[ARMS.index(arm)//2]
                possible = observed or (arm.startswith('expanded') and status==200)
                ready = available+lag*1_000_000
                earliest = next((p for p in range(at+1,min(len(normal),at+5))
                                 if possible and ready<arrival[p]),-1)
                # Absence is allowed if the fallback rejected continuity.
                check(start==-1 or start==earliest)
                g = route(refs,at,known,normal,isolated,mask,start)
                g.update(known=int(known),hidden=int(not observed),
                         known_neighbour_diff=g['neighbour_diff'] if known else 0,
                         eligible=int(earliest>=0),eligible_but_isolated=int(earliest>=0 and start<0),
                         later_than_tick=int(start>at+1),restored_hidden=int(not observed and start>=0))
                for name in groups:
                    routes[name+'/'+arm].update(g)
            for view in VIEWS:
                cells,summary = evaluate(views[view],normal,isolated,mask)
                for name in groups:
                    k = f'{name}/{arm}/{view}'
                    stats[k].update(summary)
                    if name in ('all_openings','first_each'):
                        for q,x in enumerate(cells):
                            phase[k+'/'+str(q)].update(x)
                passed = summary['passed']
                if side>=0:
                    modes[arm,view,m].update(n=1,passed=passed)
                    per_case[arm,view,i,side].update(n=1,passed=passed)
    overlap = sum(m==0 and side>=0 for i,m,at,known,side,*_ in runs)
    check(len(membership)==392 and len(faults)==554 and overlap==8)
    check(faults=={(i,j) for i in records for j in records[i][3]})
    mode_pass = Counter()
    failures = defaultdict(list)
    for (arm,view,m),row in sorted(modes.items()):
        check(row['n']==8)
        name = f'{arm}/{view}'
        mode_pass[name] += row['passed']==8
        if row['passed']!=8:
            failures[name].append([m,row['passed']])
    case_pass = defaultdict(list)
    for (arm,view,i,side),row in sorted(per_case.items()):
        check(row['n']==49)
        case_pass[f'{arm}/{view}'].append(row['passed'])
    for k,row in stats.items():
        name,arm,view = k.split('/')
        normal,isolated = (stats[f'{name}/{base}/{view}'] for base in ('base','isolate'))
        check(row['n']==normal['n']==isolated['n'])
        check(row['correct']+row['uncertain']+row['excluded']==row['n'])
        for before,prefix in ((normal,''),(isolated,'vs_isolate_')):
            check(row['correct']==before['correct']-row[prefix+'lost']+row[prefix+'gained'])
            check(row['excluded']==before['excluded']+row[prefix+'new_exclusions']-row[prefix+'saved'])
    check(digest(trial.DEST)==pin and digest(prior.DEST)==PIN and digest(prior.b.DEST)==prior.REFERENCE)
    return dict(records=pin,previous=PIN,original=prior.REFERENCE,code=digest(Path(__file__)),
                stats=stats,by_phase=phase,routes=routes,complete_mode_passes=mode_pass,
                failed_modes=failures,passes_per_case={k:sorted(v) for k,v in case_pass.items()},
                unique_disruptions=len(runs),overlap=overlap,measured_latency=None)


if __name__=='__main__':
    check(len(sys.argv) in (3,4) and sys.argv[3:] in ([],['--write']))
    print(cap.t.verify_or_write(DEST,audit(Path(sys.argv[1]),sys.argv[2]),len(sys.argv)==4))
