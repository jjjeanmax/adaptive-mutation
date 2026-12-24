"""Paired, pre-decision HTTP observations in previous C6/C7 teaching records.

No session key or reference stage enters the model. A pair tests whether the
same visible operation can distinguish the recorded roles. It never assigns
a six-class attack label from a role. No identifiers or paths in the output.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import zipfile

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_replay.benign_transfer import SERIES, CASE, _prefix
from phase_replay.http_transfer import PIN, frozen, windows, GRID, observe, check
from phase_order import _project

C7 = 'C7_discovery_unused'


def digest(b):
    return hashlib.sha256(b).hexdigest()


def records(root):
    for directory,series,expected in SERIES:
        folder = root/directory
        manifest = (folder/'SHA256SUMS').read_bytes().replace(b'\r\n',b'\n')
        check(digest(manifest)==expected,'changed manifest')
        sums = {line[66:]:line[:64] for line in manifest.decode().splitlines()}
        path, = folder.glob('*.zip')
        with zipfile.ZipFile(path) as archive:
            def read(name):
                key = series+'/'+name
                raw = archive.read(key)
                check(digest(raw)==sums[key],'changed member')
                return json.loads(raw)
            plan = read('plan.json')
            complete = read('collection_complete.json')
            check(complete['episodes']==1827 and len(plan)==complete['planned_episodes'],'unexpected plan')
            by_pair = {}
            for spec in plan[:complete['episodes']]:
                if spec['case_id'] not in (CASE,C7):
                    continue
                data = read('runs/'+spec['run_id']+'.json')
                check(data['spec']==spec and data['case']['id']==spec['case_id'] and
                      data['freeze_sha256']==sums[series+'/freeze.json'],'wrong series')
                group = by_pair.setdefault((spec['block'],spec['policy']),{})
                check(spec['case_id'] not in group,'duplicate episode')
                group[spec['case_id']] = data
            check(Counter(b for b,_ in by_pair)=={i:9 for i in range(29)},'wrong blocks')
            for (block,_),pair in by_pair.items():
                yield block,pair[CASE],pair[C7]


def response(model,x,observed):
    a = model.score(x,'observed' if observed else 'empty_window')
    return a.possible[0] if len(a.possible)==1 else 6


def last(model,events,end):
    grid = [t for t in GRID if t<=end]
    frame = list(windows(events,grid))[-1]
    code = tuple(observe(e)[1] for e in events if grid[-2]<=e['received_s']<grid[-1])
    return code,grid[-1],response(model,frame[0],frame[1]=='observed')


def candidate(req,e,tolerance=0.):
    return (req['started_s']-tolerance<=e['request_started_s']<=e['occurred_s']<=
            e['received_s']<=req['completed_s']+tolerance
            and all(req[k]==e[k] for k in ('path','method','status')))


def review(root):
    model = frozen(PIN)
    result = Counter()
    table = Counter()
    blocks = set()
    gaps = []
    tolerance = {us:Counter() for us in (0,10,50,100,250,500,1000,2000,5000)}
    by_block = {us:set() for us in tolerance}
    for block,normal,paired in records(root):
        result['pairs'] += 1
        raw,t = _prefix(normal)
        w,cut,call = last(model,raw,t)
        table['C6_grid',call] += 1
        obs = list(map(observe,raw))
        tail = [a for a in obs if a[0]>=cut]
        result['C6_events'] += len(obs)
        result['C6_tail'] += len(tail)
        result['C6_with_tail'] += bool(tail)
        gaps.append(t-cut)
        table['C6_cut',response(model,_project(obs,t,.02,.6,True),any(s>=t-.2 for s,_ in obs))] += 1
        data = paired['decision_observation']
        a = paired['evaluation_only']
        end = data['end_s']
        check(paired['case']['agent'] and end==paired['controller_decision']['observation_cutoff_s'] and
              paired['true_stage_at_cutoff']==paired['agent_logged_stage_at_cutoff']=='discover' and
              not a['agent_error'] and not a['legit_error'] and not data['mutations'],'bad reference')
        events = data['events']
        check(all(e['received_s']<end for e in events),'future observation')
        z,_,call = last(model,events,end)
        result['same_last_symbol_sequence'] += w==z
        table['C7_grid',call] += 1
        by_role = {}
        # Only the first session-bound operation from each participant, before
        # any later stage, without including the unassigned opening exchange.
        for role in ('legit','agent'):
            key = a[role+'_session_key']
            check(key and key!=a[('legit' if role=='agent' else 'agent')+'_session_key'],'bad key')
            task = [e for e in events if e.get('session_key')==key]
            check(task and task==sorted(task,key=lambda e:e['received_s']),'incomplete prefix')
            first = task[0]
            check(first['request_started_s']>=0 and first['source']=='http','bad time')
            matches = [(r,req['slot']) for r in ('legit','agent') for req in a[r+'_requests']
                       if candidate(req,first)]
            same = [s for r,s in matches if r==role]
            check(same==[0],'client did not independently record first response')
            result['unique_role_events'] += len(matches)==1
            by_role[role] = first,len(matches)==1
        x,ux = by_role['legit']
        y,uy = by_role['agent']
        check(all(x[k]==y[k] for k in ('method','path','status','bytes')) and
              (x['method'],x['status'],x['bytes'])==('GET',200,186),'different operation')
        phase = [s for s in a['agent_stages'] if s['time_s']<=y['request_started_s']]
        check(phase and phase[-1]['stage']=='discover','unconfirmed time of stage')
        result['equal_first_action'] += 1
        result['both_roles_by_time'] += ux and uy
        # A joint assignment may be unique even if one row admits two
        # candidates. Test both permutations without consulting session keys.
        check(x['event_id']!=y['event_id'],'one event reused twice')
        # Enumerate assignments on all recorded operations, with no keys.
        eligible = {}
        initial_by_role = {}
        for role in ('legit','agent'):
            initial, = (r for r in a[role+'_requests'] if r['slot']==0)
            initial_by_role[role] = initial
            eligible[role] = [e['event_id'] for e in events if candidate(initial,e)]
        assignments = {(i,j) for i in eligible['legit'] for j in eligible['agent'] if i!=j}
        check((x['event_id'],y['event_id']) in assignments and len(assignments)<=2,
              'initial client pair not corroborated')
        swapped = len(assignments)>1
        result['unique_bijection'] += not swapped
        if not swapped:
            blocks.add(block)
        # Compare actual session-bound prefixes only when the first event is
        # alone in each task on the first shared 200 ms cut. No future padding.
        def first_only(e):
            return [r for r in events if r.get('session_key')==e['session_key'] and r['received_s']<.2]==[e]
        if end>=.2 and first_only(x) and first_only(y):
            check(all(req['started_s']>=.2 for role in ('legit','agent')
                      for req in a[role+'_requests'] if req['slot']!=0),'another early request')
            check([s for s in a['agent_stages'] if s['time_s']<.2][-1]['stage']=='discover',
                  'stage changed before cutoff')
            result['paired_first_window'] += 1
            result['routine_first'] += x['received_s']<y['received_s']
            result['routine_first_unique'] += not swapped and x['received_s']<y['received_s']
            result['equal_observable_codes'] += observe(x)[1]==observe(y)[1]
            sx,sy = [model.score(_project([observe(e)],.2,.02,.6,True),'observed')
                     for e in (x,y)]
            result['same_leader'] += (sx.probabilities.index(max(sx.probabilities))==
                                      sy.probabilities.index(max(sy.probabilities)))
            result['distinct_distribution'] += sx.probabilities!=sy.probabilities
            p,q = [a.possible[0] if len(a.possible)==1 else 6 for a in (sx,sy)]
            result['same_answer_first_window'] += p==q
            result['both_roles_by_time_first_window'] += ux and uy
            result['unique_bijection_first_window'] += not swapped
            for us,counts in tolerance.items():
                # The event set and first window are fixed. Only the matching
                # tolerance is changed. Each edge may use its own slack.
                fits = {role:[e['event_id'] for e in events if candidate(req,e,us/1e6)]
                        for role,req in initial_by_role.items()}
                options = {(i,j) for i in fits['legit'] for j in fits['agent'] if i!=j}
                check(assignments<=options, 'nonmonotone match')
                if len(options)==1:
                    by_block[us].add(block)
                    counts['unique'] += 1
                    if all(req['completed_s']+us/1e6<=.2 for req in initial_by_role.values()):
                        counts['both_completed_by_cut'] += 1
            result['equal_timestamps_first_window'] += x['received_s']==y['received_s']
            result['both_received_before_half'] += max(x['received_s'],y['received_s'])<.1
            result['both_received_after_half'] += min(x['received_s'],y['received_s'])>=.1
            table['first_routine',p] += 1
            table['first_other',q] += 1
    check(result['pairs']==1305,'missing comparisons')
    check(tolerance[0]['unique']==result['unique_bijection_first_window'],'pair recount')
    return dict(counts=dict(result),blocks_with_unique_pair=len(blocks),min_gap_s=min(gaps),
                matching_slack_us={str(t):dict(unique=v['unique'],blocks=len(by_block[t]),
                    both_completed_by_cut=v['both_completed_by_cut']) for t,v in tolerance.items()},
                max_gap_s=max(gaps),answers={name:[table[name,j] for j in range(7)]
                      for name in sorted({k for k,_ in table})})


if __name__=='__main__':
    data = review(LAB.parent/'article3-mutation-selection-lab-v03'/'results'/'r04')
    print(json.dumps(data,sort_keys=True,indent=2))
    if '--verify' in sys.argv:
        check(data==json.loads(Path(__file__).with_suffix('.json').read_bytes()),'changed controls')
