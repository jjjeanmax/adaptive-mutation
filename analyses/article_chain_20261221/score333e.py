"""Verify the sealed 333E pilot using synthetic outcomes and coordinator clocks only."""
from collections import Counter, defaultdict
from hashlib import sha256
import itertools
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from eve333e import ARCHIVE, ROLES, check, digest, expressions, pins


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
    seal = load(root, 'seal333e.json')
    check(seal == {'code':pins(), 'files':{f:sha256((root/f).read_bytes()).hexdigest() for f in ARCHIVE}})
    schedule = load(root, 'keys.json')
    expected = {(doc, form, kind, condition, purpose)
                for doc, form, kind, condition in itertools.product(
                (1,2), (1,3), (1,8,32), ('active','missing','changed'))
                for purpose in ([1] if kind == 1 else [1,kind])}
    check(len(schedule)==len(expected)==60)
    ordered = [k for _, arms in schedule for k,_ in arms]
    check(len(set(ordered)) == len(ordered) == 120)
    timing = rows(root, 'timing')
    check([x[0] for x in timing] == ordered)
    timing = iter(timing)
    peers = {}
    for r in ROLES:
        log = rows(root, r)
        want = [(a,k) for _, arms in schedule for k,arm in arms if arm or r in ('data','exercise')
                for a in ('prepare','run')]
        check([(a,k) for a,k,_ in log] == want)
        peers[r] = {(a,k):v for a,k,v in log}
    stages = defaultdict(Counter)
    pairs = defaultdict(list)
    durations = defaultdict(list)
    last = 0
    for meta, arms in schedule:
        doc, form, kind, condition, purpose, p, inputs = meta
        expected.remove((doc, form, kind, condition, purpose))
        check(sorted(arm for _,arm in arms)==[0,1])
        task = p[0][0]
        check(digest(p)==digest([[task,2,doc,1,1,2],1,*expressions(kind, form)]))
        check(inputs == [[10**6+doc*1024+i, 3+(doc+7*i)%37, 5+(3*doc+i)%83] for i in range(16)])
        by_function = {k:[{1:y*z,8:x,32:y}[k] for x,y,z in inputs] for k in (1,8,32)}
        check(len({digest(v) for v in by_function.values()})==3)
        fp = digest(p)
        delta = {}
        for key, arm in arms:
            k, begin, ready, start, data, pred = next(timing)
            check(k == key and last < begin <= ready <= start <= data[0] and data == sorted(data))
            last = data[-1]
            for r in ROLES:
                if not arm and r in ('source','service'):
                    continue
                prior = {'active':2, 'missing':None, 'changed':1}[condition]
                extra = {'data':inputs,'source':prior}.get(r)
                check(peers[r]['prepare',k] == [fp, digest(extra)])
            check(peers['data']['run',k] == [fp, inputs])
            use = peers['exercise']['run',k]
            check(use[:3] == [fp, digest(inputs), by_function[kind]] and use[3] >= 0)
            delta[arm] = [t-start for t in data]
            label = 'observed' if arm else 'control'
            durations[label+'_preparation'].append(ready-begin)
            durations[label+'_including_preparation_to_result'].append(data[-1]-begin)
            for name,t in zip(('read_send','read_return','exercise_send','exercise_return'),data):
                durations[label+'_'+name].append(t-start)
            if not arm:
                check(pred is None)
                continue
            check(start <= pred[0] and pred == sorted(pred))
            last = max(last,pred[-1])
            registered = pred[-1]-start
            durations['confirmed'].append(registered)
            durations['including_preparation_to_confirmed'].append(pred[-1]-begin)
            bind, forecast = peers['source']['run',k]
            check(bind == fp and peers['service']['run',k] == [fp,digest(forecast),forecast])
            kinds, roles, stop = forecast
            check(stop is False and len(kinds)==4 and len(roles)==7)
            predicted, answer = kinds[2], roles[3]
            check(answer == predicted and answer in (kind,63))
            if condition != 'active':
                check(kinds == [63]*4 and roles[1:6] == [63]*5)
        early = registered < min(250_000_000, delta[0][2], delta[1][2])
        strict = registered < min(250_000_000, delta[0][0], delta[1][0])
        for group in (condition, condition+'_purpose_'+str(purpose)):
            s = stages[group]
            s['n'] += 1
            s['function_correct'] += predicted == kind
            s['purpose_correct'] += answer == purpose
            s['unknown'] += answer == 63
            s['purpose_wrong_singleton'] += answer not in (purpose,63)
            s['under_250ms'] += registered < 250_000_000
            s['before_own_send'] += registered < delta[1][2]
            s['inside_application_interval'] += delta[1][2] <= registered <= delta[1][3]
            s['confirmed_after_result'] += registered > delta[1][3]
            s['early'] += early
            s['early_and_function_correct'] += early and predicted == kind
            s['early_and_purpose_correct'] += early and answer == purpose
            s['strict'] += strict
            s['strict_and_purpose_correct'] += strict and answer == purpose
        durations['paired_return_change'].append(delta[1][3]-delta[0][3])
        if kind != 1:
            pairs[condition,fp].append((purpose,answer))
    check(not expected and len(pairs)==24)
    twins = Counter()
    for (condition,_), group in pairs.items():
        check(len(group)==2 and len(set(y for y,_ in group))==2)
        twins[condition+'_pairs'] += 1
        twins[condition+'_same_answer'] += group[0][1] == group[1][1]
        twins[condition+'_both_correct'] += all(y == a for y,a in group)
    return dict(paired_jobs=60, computations=120, conditions=stages, twins=twins,
                ns_p50_p95_max={k:percentiles(v) for k,v in durations.items()})


if __name__ == '__main__':
    print(json.dumps(score(Path(sys.argv[1])), sort_keys=True, indent=2))
