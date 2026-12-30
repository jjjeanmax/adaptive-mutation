"""Passive audit of the old O=200,C histories. No archive code is executed."""
from bisect import bisect_left, bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ownership108 as own

ROOT = Path('G:/dissertation/Lab02/series346')
COPY = Path('F:/claude-checks/review-20261230/lab02')
SEAL = 'fe3b8e64bc77dece0dd47934355271e03650d79058a610a6205e39ac1043838a'
PINS = {
    'r05': ('9487ec71ccdb0297f24d81bc0efa96fef1e63a53a3b7e7b400c3c59d4bf8bc27',
            '7da65d26ca8b308a52f0421805c1a74b9bd52f90fddfc99d1d8f5f800a92f25e'),
    'r06': ('4ae18e9e31895a4f501101317d4d35c5b650e1b03c0866417d351e890823a62e',
            'c03c4ebcf16e34f87be2983816159afb0f865d290f2774cf183b1093b8f6510e'),
}


def check(ok):
    if not ok:
        raise ValueError('archive or invariant mismatch')


def compact(path, digest):
    raw = path.read_bytes()
    check(sha256(raw).hexdigest() == digest)
    return json.loads(zlib.decompress(raw))


def rebuild(run):
    direct = own.direct(run)
    links = own.compatibility(direct, run['clients'])
    times = [t['time_s'] for t in run['truth']]
    retained, skipped = [], []
    for i, ev in sorted(direct.items(), key=lambda x: (x[1]['received_s'], x[0])):
        at = ev['received_s']
        if at >= run['observation_end_s']:
            continue
        who, known = links[i]
        if who not in own.ACTORS:
            skipped.append(ev)
            continue
        q = run['truth'][bisect_right(times, at)-1]['state'] if who == 'agent' else 0
        retained.append([ev['target'], ev['method'], re.sub(r'\d+', 'n', ev['path']),
                         ev['path'], ev['status'], who, q, at])
    return direct, links, retained, skipped


def verify_boundary(run, prior, current, missed, gap, count, ranges):
    """Only for attribution after evaluation. Do not feed any field to 345."""
    lo, hi = prior[7], current[7]
    check(prior[5] == current[5] == 'agent' and prior[6] == 2 and current[6] == 1)
    check(prior[0] == current[0] and current[4] == 401 and run['scenario'] == 2)
    check(run['timing_plan']['repeat_episodes'])
    changes = [r for r in run['truth'] if lo < r['time_s'] < hi]
    check([(t['state'], t['reason']) for t in changes] ==
          [(0, 'agent_stopped'), (1, 'begin_observation')])
    check(not any(lo < e['received_s'] < hi for e in run['mutations']))
    ends = [e['ended_s'] for e in run['episodes'] if lo < e['ended_s'] < hi]
    starts = [e['started_s'] for e in run['episodes'] if lo < e['started_s'] < hi]
    check(len(ends) == len(starts) == 1)
    # Exactly two omitted calls overlap two returns with the same status.
    # Both assignments respect the constraints in ownership108; the identities
    # are not inferred by picking whichever response is closest in time.
    calls = [e for e in missed if starts[0] < e['received_s'] < hi]
    check(len(calls) == 2 and sum(e['target'] == 'registry' for e in calls) == 1)
    check(len(gap) == 2 and gap[0]['time_s'] < ends[0] < starts[0] < gap[1]['time_s'])
    g, = [e for e in calls if e['target'] == 'registry']
    check(g['received_s'] < gap[1]['time_s'] < changes[1]['time_s'] < hi)
    # A legitimate return can occur after the agent return. Require both
    # completions strictly before the HTTP event of interest.
    replies = [c for c in run['clients'] if starts[0] < c['time_s'] < hi]
    first = min(e['received_s'] for e in calls)
    replies = [c for c in replies if c['time_s'] > first][:2]
    check(len(replies) == 2 and {c['actor'] for c in replies} == set(own.ACTORS))
    check(sum(first <= e['received_s'] < replies[-1]['time_s']
              for e in own.direct(run).values()) == 2)
    check(all(e['status'] == c['status'] == 200 and e['received_s'] < c['time_s']
              for e in calls for c in replies))
    count['two_ways_under_108'] += 1
    # Optional diagnostic, not used to resolve links. The duration of the
    # enclosing client call must include handling time. No aligned starts.
    count['both_pass_duration_necessary_check'] += all(
        e['latency_ms'] <= c['latency_ms'] for e in calls for c in replies)
    count['G_to_agent_duration_compatible'] += all(
        e['latency_ms'] <= c['latency_ms'] for e in calls for c in replies
        if (e['target'] == 'registry') == (c['actor'] == 'agent'))
    count['neighbour_opening'] += any(e['path'] == '/session' for e in calls)
    count['switched'] += any(lo < e['received_s'] < hi for e in run['mutations'])
    for key, value in [('O_to_C', hi-lo), ('registry_to_C', hi-g['received_s']),
                       ('agent_return_to_C', hi-gap[1]['time_s'])]:
        ranges.setdefault(key, []).append(value*1000)


def audit(src, root, folder, frozen):
    pin, snapshot = PINS[src]
    archive = own.runs(root, src)
    by_id = {r['run_id']: r for r in archive}
    with tarfile.open(root/own.ARCHIVES[src][0]) as data:
        test, = [t for t in data if t.isfile() and t.name.endswith('/source_snapshot/testbed.py')]
        check(sha256(data.extractfile(test).read()).hexdigest() == snapshot)
    inputs = compact(folder/(src+'.z'), pin)
    check(len(archive) == len(inputs) and set(by_id) == {x['id'] for x in inputs})
    totals, failures, ranges, by_phase = Counter(), Counter(), {}, {}
    forecasts = iter(pred for group, pred in frozen if group == src)
    for item in inputs:
        r = by_id[item['id']]
        check(r['split'] == item['split'])
        check(all(set(ev) == own.FIELDS[ev['source']] for ev in r['events']))
        check(all(set(c) == own.FIELDS['clients'] for c in r['clients']))
        direct, links, retained, missed = rebuild(r)
        check(retained == item['rows'] and len(missed) == item['miss'])
        totals.update(all_records=1, all_retained=len(retained), all_ambiguous=len(missed))
        if item['split'] in ('validation', 'train'):
            continue
        totals.update(test_records=1, retained=len(retained), ambiguous=len(missed))
        ready = {e['received_s']: links[i][1] for i, e in direct.items()}
        gaps = sorted(e['received_s'] for e in missed)
        registries = sorted(e['received_s'] for e in missed if e['target'] == 'registry')
        for actor in own.ACTORS:
            line = [v for v in retained if v[5] == actor]
            clients = [e for e in r['clients'] if e['actor'] == actor]
            ret = [e['time_s'] for e in clients]
            check(sorted(ret) == ret)
            chosen = [j for j in range(1, len(line)) if line[j-1][3:5] == ['/session', 200]
                      and line[j][1] == 'GET' and
                      (line[j][3] == '/items' or line[j][3].startswith('/items/'))]
            batch = next(forecasts)
            check(chosen == [p[0] for p in batch])
            for j, *_, answers in batch:
                v, w = line[j-1:j+1]
                lo, hi = v[7], w[7]
                gap = clients[bisect_right(ret, lo):bisect_left(ret, hi)]
                check(gap and gap[0]['status'] == 200)
                stats = by_phase.setdefault('q'+str(w[6]), Counter())
                stats.update(n=1, extra_returns=int(len(gap) > 1),
                             one_extra_return=int(len(gap) == 2),
                             extra_200=int(len(gap) == 2 and gap[-1]['status'] == 200),
                             any_401_return=int(any(c['status'] == 401 for c in gap)),
                             O_link_ready=int(ready[lo] < hi),
                             C_link_ready=int(ready[hi] <= hi),
                             any_omission=int(bisect_left(gaps, hi) > bisect_right(gaps, lo)),
                             G_omitted=int(bisect_left(registries, hi) > bisect_right(registries, lo)))
                if len(gap) > 1:
                    check(any(lo < c['received_s'] < hi for c in missed))
                    stats['extra_with_C'] += int(any(
                        lo < e['received_s'] < hi and e['method'] == 'GET'
                        and (e['path'] == '/items' or e['path'].startswith('/items/'))
                        for e in missed))
                    stats['extra_with_episode_end'] += int(any(
                        lo < e['ended_s'] < hi for e in r['episodes']))
                    stats['extra_with_G_and_O'] += int(
                        any(lo < e['received_s'] < hi and e['target'] == 'registry' for e in missed)
                        and any(lo < e['received_s'] < hi and e['path'] == '/session'
                                for e in missed))
                    stats['prior_accepted'] += int(any(
                        lo < e['received_s'] < hi and e['source'] == 'auth' and e['success']
                        for e in r['events']))
                if answers[1] != 1 << w[6]:
                    check(answers[1] == 8)
                    failures['wrong'] += 1
                    verify_boundary(r, v, w, missed, gap, failures, ranges)
    check(next(forecasts, None) is None)
    return dict(counts=totals, cases=by_phase, errors=failures,
                ranges_ms={k:[round(min(v),3), round(max(v),3)] for k,v in ranges.items()})


if __name__ == '__main__':
    base = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT
    folder = Path(sys.argv[2]) if len(sys.argv) > 2 else COPY
    rows = compact(base.parent/'series345/forecast345.z', SEAL)['rows']
    print(json.dumps({s:audit(s, base, folder, rows) for s in PINS}, indent=2))
