"""Verify the sealed 333H pilot using synthetic outcomes and separate clock domains."""
from collections import Counter, defaultdict
from hashlib import sha256
import itertools
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from eve333h import ARCHIVE, ROLES, check, digest, expressions, pins


def load(root, key):
    return json.loads((root/key).read_bytes())


def rows(root, key):
    return list(map(json.loads, (root/(key + '.jsonl')).read_bytes().splitlines()))


def percentiles(ns):
    v = sorted(ns)
    return [v[(len(v)*p-1)//100] for p in (50,95,100)]


def score(root):
    root = root.resolve(strict=True)
    check(root.drive.upper() == 'G:')
    seal = load(root, 'seal333h.json')
    check(seal == {'code':pins(), 'files':{f:sha256((root/f).read_bytes()).hexdigest() for f in ARCHIVE}})
    schedule = load(root, 'keys.json')
    expected = {(doc, form, kind, condition, purpose)
                for doc, form, kind, condition in itertools.product(
                (1,2), (1,3), (1,8,32), ('active','missing','changed'))
                for purpose in ([1] if kind == 1 else [1,kind])}
    check(len(schedule)==len(expected)==60)
    ordered = [k for _, arms in schedule for k,_ in arms]
    check(len(set(ordered)) == len(ordered) == 180)
    timing = rows(root, 'timing')
    check([x[0] for x in timing] == ordered)
    timing = iter(timing)
    peers, identities = {}, defaultdict(set)
    for r in ROLES:
        log = rows(root, r)
        want = []
        for _, arms in schedule:
            for k, arm in arms:
                if not arm and r in ('service','source'):
                    continue
                want.append(('prepare',k))
                if arm == 2 and r == 'exercise':
                    want.append(('offer',k))
                want.append(('run',k))
                if r == 'service':
                    want.append(('flushed',k))
        check([(a,k) for a,k,_ in log] == want)
        peers[r] = {(a,k):v for a,k,v in log}
    stages = defaultdict(Counter)
    pairs = defaultdict(list)
    durations = defaultdict(list)
    paired = defaultdict(Counter)
    last = 0
    for meta, arms in schedule:
        doc, form, kind, condition, purpose, p, inputs = meta
        expected.remove((doc, form, kind, condition, purpose))
        check(sorted(arm for _,arm in arms)==[0,1,2])
        task = p[0][0]
        check(digest(p)==digest([[task,2,doc,1,1,2],1,*expressions(kind, form)]))
        check(inputs == [[10**6+doc*1024+i, 3+(doc+7*i)%37, 5+(3*doc+i)%83] for i in range(16)])
        by_function = {k:[{1:y*z,8:x,32:y}[k] for x,y,z in inputs] for k in (1,8,32)}
        check(len({digest(v) for v in by_function.values()})==3)
        fp = digest(p)
        delta, totals, answers = {}, {}, {}
        for key, arm in arms:
            k, begin, ready, start, data, pred, ack = next(timing)
            check(k == key and last < begin <= ready <= start <= data[0] and data == sorted(data))
            check(len(data)==5)
            if arm:
                check(len(pred)==5 and data[1]<pred[0] and pred==sorted(pred))
                durations[('ordinary' if arm==1 else 'prepared')+'_dispatch_gap'].append(pred[0]-data[0])
                pred = pred[:1]+pred[2:]
            data = data[:1]+data[2:]
            last = data[-1]
            prior = {'active':2, 'missing':None, 'changed':1}[condition]
            for r in ROLES:
                if not arm and r in ('source','service'):
                    continue
                extra = {'data':inputs,'source':[prior,arm==2]}.get(r)
                prep = peers[r]['prepare',k]
                check(prep[:2] == [fp, digest(extra)] and len(prep)==5)
                identities[r].add(tuple(prep[2]))
                if arm != 2 or r != 'source':
                    check(prep[3] is None)
            check(peers['data']['run',k] == [fp, inputs])
            use = peers['exercise']['run',k]
            check(use[:3] == [fp, digest(inputs), by_function[kind]])
            receive, first, done, local = use[3:]
            exercise_ready = peers['exercise']['prepare',k][4]
            check(exercise_ready <= receive <= first <= done)
            delta[arm] = [t-start for t in data]
            totals[arm] = data[-1]-begin
            label = ('control','ordinary','prepared')[arm]
            durations[label+'_preparation'].append(ready-begin)
            durations[label+'_including_preparation_to_result'].append(totals[arm])
            durations[label+'_received_to_first'].append(first-receive)
            for name,t in zip(('read_send','read_return','exercise_send','exercise_return'),data):
                durations[label+'_'+name].append(t-start)
            if arm != 2:
                check(local is None and ack is None)
            if not arm:
                check(pred is None)
                continue
            check(start <= pred[0] and pred == sorted(pred))
            last = max(last,pred[-1])
            registered = pred[-1]-start
            durations[label+'_confirmed'].append(registered)
            durations[label+'_including_preparation_to_confirmed'].append(pred[-1]-begin)
            bind, forecast = peers['source']['run',k]
            received = peers['service']['run',k]
            check(bind == fp and received[:3] == [fp,digest(forecast),forecast])
            arrived, verified = received[3:]
            flushed = peers['service']['flushed',k]
            check(peers['service']['prepare',k][4] <= arrived <= verified <= flushed)
            durations[label+'_first_minus_flush'].append(first-flushed)
            durations[label+'_verify_and_flush'].append(flushed-arrived)
            kinds, roles, stop = forecast
            check(stop is False and len(kinds)==4 and len(roles)==7)
            predicted, answer = kinds[2], roles[3]
            check(answer == predicted and answer in (kind,63))
            if condition != 'active':
                check(kinds == [63]*4 and roles[1:6] == [63]*5)
            if arm == 2:
                check(begin <= ack[0] <= ack[1] <= ack[2] <= ready)
                proposal = peers['source']['prepare',k][3]
                if prior is not None:
                    old = [[task,prior,*p[0][2:]],*p[1:]]
                    check(proposal == [k,digest(old),kind])
                else:
                    check(proposal is None)
                receipt, proof, agreed = peers['exercise']['offer',k]
                check(receipt == fp and proof == digest(proposal) and exercise_ready <= agreed <= receive)
                tested, local_answer, recorded = local
                check(receive <= tested <= recorded <= first)
                fresh = data[2]-begin < 10**9 and agreed < tested < agreed + 10**9
                check(local_answer == (kind if condition=='active' and fresh else 63))
                durations['proposal_ack_from_begin'].append(ack[2]-begin)
                durations['proposal_round_trip'].append(ack[2]-ack[1])
                durations['proposal_validation'].append(recorded-tested)
            answers[arm] = (registered, arrived, verified, flushed, receive, first, answer, local)
        for arm,label in ((1,'ordinary'),(2,'prepared')):
            registered, arrived, verified, flushed, receive, first, answer, local = answers[arm]
            early = registered < min(250_000_000, delta[0][2], delta[arm][2])
            strict = registered < min(250_000_000, delta[0][0], delta[arm][0])
            for group in ('all',condition, condition+'_purpose_'+str(purpose)):
                s = stages[label+'_'+group]
                s['n'] += 1
                s['function_correct'] += answer == kind
                s['purpose_correct'] += answer == purpose
                s['unknown'] += answer == 63
                s['purpose_wrong_singleton'] += answer not in (purpose,63)
                s['parsed_before_first'] += arrived < first
                s['verified_before_first'] += verified < first
                s['flushed_before_data'] += flushed < receive
                s['flushed_before_first'] += flushed < first
                s['flushed_and_function_correct_before_first'] += flushed < first and answer == kind
                s['flushed_and_purpose_correct_before_first'] += flushed < first and answer == purpose
                s['coordinator_under_250ms'] += registered < 250_000_000
                s['coordinator_inside_interval'] += delta[arm][2] <= registered <= delta[arm][3]
                s['coordinator_early'] += early
                s['coordinator_strict'] += strict
                if local is not None:
                    _, value, recorded = local
                    s['local_unknown'] += value == 63
                    s['local_valid_before_first'] += value != 63 and recorded < first
                    s['local_function_correct_before_first'] += value == kind and recorded < first
                    s['local_purpose_correct_before_first'] += value == purpose and recorded < first
                    s['local_purpose_wrong_singleton'] += value not in (purpose,63)
            if kind != 1:
                pairs[label,condition,fp].append((purpose,answer))
                if local is not None:
                    pairs['local',condition,fp].append((purpose,local[1]))
        _,_,_,written,_,first1,answer,_ = answers[1]
        _,_,_,_,_,first2,_,(_,value,recorded) = answers[2]
        for target,truth in (('function',kind),('purpose',purpose)):
            old = written<first1 and answer==truth
            new = recorded<first2 and value==truth
            key = 'both' if old and new else 'ordinary_only' if old else 'local_only' if new else 'neither'
            paired[condition+'_'+target][key] += 1
        for i,j,name in ((1,0,'ordinary_control'),(2,0,'prepared_control'),(2,1,'prepared_ordinary')):
            durations[name+'_return_change'].append(delta[i][3]-delta[j][3])
            durations[name+'_total_change'].append(totals[i]-totals[j])
    check(not expected and len(pairs)==72 and all(len(x)==1 for x in identities.values()))
    ids = {role:next(iter(values)) for role,values in identities.items()}
    for a,b in (('service','exercise'),('source','data')):
        check(ids[a][0] == ids[b][0] and ids[a][1] != ids[b][1])
    check(ids['source'][0] != ids['service'][0])
    twins = Counter()
    for (label,condition,_), group in pairs.items():
        check(len(group)==2 and len(set(y for y,_ in group))==2)
        key = label+'_'+condition
        twins[key+'_pairs'] += 1
        twins[key+'_same_answer'] += group[0][1] == group[1][1]
        twins[key+'_both_correct'] += all(y == a for y,a in group)
    return dict(paired_jobs=60, computations=180, independent_confirmations=120, conditions=stages,
                twins=twins, paired_timely=paired, ns_p50_p95_max={k:percentiles(v) for k,v in durations.items()})


if __name__ == '__main__':
    print(json.dumps(score(Path(sys.argv[1])), sort_keys=True, indent=2))
