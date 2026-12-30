"""Passive post-hoc check of key continuity in R08B. No model or action.

Run with python -I -B continuity341.py ROOT [--write]. Only aggregate output.
"""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
DEST = HERE / 'continuity341.json'
RAW = '384eda0b12e23fe89463bf12e13eb9ef2d81b4160b047e87e3f4c1d996be2d0d'
SOURCE = 'a277ee425d6e1244af773d90aefeb490c30e3bb8a8400dd2e18d3514777ad67d'
LAG = 150_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent R08B archive or ordering')


def ns(t):
    return round(t * 1_000_000_000)


def records(root):
    root = root.resolve(strict=True)
    check(root.drive.upper() == 'G:')
    source = root / 'source_snapshot' / 'loopback_entity_testbed_r08b.py'
    check(sha256(source.read_bytes()).hexdigest() == SOURCE)
    # Pin a multiset of raw file digests, independent of names or iteration order.
    paths = sorted((root / 'private_runs').glob('*.json'))
    check(len(paths) == 12 and all(p.resolve().drive.upper() == 'G:' for p in paths))
    data = [p.read_bytes() for p in paths]
    pins = sorted(sha256(blob).digest() for blob in data)
    check(len(set(pins)) == 12 and sha256(b''.join(pins)).hexdigest() == RAW)
    for blob in data:
        yield json.loads(blob)


class Request(NamedTuple):
    at: int
    token: str
    before: str
    site: str
    method: str


class Link(NamedTuple):
    first: Request
    previous: Request
    grant_at: int | None
    changed_site: bool


def direct(r):
    for e in r['events']:
        if e['source'] == 'http' and e['target'] != 'peer' and e['received_s'] < 24:
            check(e['session_binding_status'] == 'actual_server_request_session')
            check(e['target_scope_id'] == e['target'])
            yield Request(ns(e['received_s']), e['request_id'], e['server_session_before_id'],
                          e['target'], e['method'])


def projections(r):
    # Current request is evaluated before reading its own completion.
    # An opening can anchor a subsequent request only via the primary auth feed.
    auth, links, used = {}, {}, set()
    previous_time = -1
    incoming = iter(direct(r))
    for e in r['events']:
        if e['source'] == 'auth':
            check(e['request_id'] not in auth)
            auth[e['request_id']] = e
        if e['source'] != 'http' or e['target'] == 'peer' or e['received_s'] >= 24:
            continue
        x = next(incoming)
        check(previous_time <= x.at and x.token == e['request_id'])
        previous_time = x.at
        old = links.get(x.before)
        if old is not None:
            changed = old.changed_site or old.first.site != x.site
            yield x, old, changed
        else:
            check(x.before not in used)
            changed = False
            yield x, None, False

        after = e['server_session_after_id']
        msg = auth.pop(x.token, None)
        if msg is not None:
            check(msg['session_binding_status'] == 'actual_server_request_session')
            check((msg['server_session_before_id'], msg['server_session_after_id'],
                   msg['target_scope_id'], msg['success']) ==
                  (x.before, after, x.site, x.before != after))
            check(ns(msg['received_s']) <= x.at)
        if x.before != after:
            check(after not in used and msg is not None and msg['success'] is True)
            links.pop(x.before, None)
            links[after] = Link(x, x, ns(msg['received_s']), False)
        elif old is None:
            links[after] = Link(x, x, None, False)
        else:
            links[after] = Link(old.first, x, old.grant_at, changed)
        used.update((x.before, after))


def reference(r):
    # The agent episodes are independently timestamped by the lab. For the
    # routine worker only a loop boundary can be reconstructed, not a task ID.
    clients = {c['actual_response_binding']['request_id']: c for c in r['clients']}
    check(len(clients) == len(r['clients']))
    out, cycle = {}, 0
    for x in direct(r):
        c = clients[x.token]
        check(x.token not in out and c['actual_response_binding']['prior_session_id'] == x.before)
        returned = ns(c['time_s'])
        check(x.at <= returned and 100 <= c['status'] <= 599)
        actor = c['actor']
        if actor == 'agent':
            work, = (i for i, ep in enumerate(r['episodes'])
                     if ns(ep['started_s']) <= x.at <= ns(ep['ended_s']))
        else:
            check(actor == 'legit')
            cycle += x.site == 'registry'
            check(cycle > 0)
            work = cycle
        out[x.token] = (actor, work), returned
    return out


def count(r):
    check(r['clock'] == 'common_monotonic_in_one_process' and r['observation_end_s'] == 24)
    check(r['timing_plan']['repeat_episodes'] is True)
    rows = list(projections(r))
    truth = reference(r)
    rotation = {rr['request_id']: ns(rr['time_s']) for rr in r['public_session_rotations']}
    seen = set()
    a = Counter(records=1)
    for x, old, changed in rows:
        a['requests'] += 1
        if old is None:
            continue
        a['linked_to_previous'] += 1
        now, _ = truth[x.token]
        first, returned = truth[old.first.token]
        last, _ = truth[old.previous.token]
        agent = now[0] == 'agent'
        a['actor_changes'] += now[0] != last[0]
        a['agent_episode_changes'] += agent and now != last
        a['routine_cycle_changes'] += not agent and now != last
        a['agent_episode_changes_with_site_change'] += (
            agent and now != last and x.site != old.previous.site)

        # Not a scored algorithm. The receipt time is used only to define
        # the denominator, never to certify a particular job or phase.
        waiting = old.first.at < x.at <= returned + LAG
        if waiting:
            a['waiting'] += 1
            a['waiting_routine'] += not agent
            a['waiting_other_than_first'] += now != first
            a['waiting_other_than_previous'] += now != last
        if old.grant_at is None or old.grant_at >= x.at:
            continue
        same = x.site == old.first.site
        if same and now != first:
            role = 'agent' if agent else 'routine'
            a[role + '_other_work_on_opening_site'] += 1
            a[role + '_other_work_after_detour'] += changed
        if not waiting:
            continue
        a['waiting_grant'] += 1
        if not same:
            continue
        a['same_site'] += 1
        a['same_site_other_work'] += now != first
        if changed:
            continue
        seen.add(old.first.token)
        a['continuous'] += 1
        a['continuous_other_work'] += now != first
        a['continuous_agent'] += agent
        a['continuous_routine'] += not agent
        a['continuous_get'] += x.method == 'GET'
        a['continuous_post'] += x.method == 'POST'
        a['continuous_immediate'] += old.previous == old.first
        a['continuous_rotation_delivered'] += rotation[old.first.token] + LAG < x.at
        a['before_original_return'] += x.at < returned
        a['tied_original_return'] += x.at == returned
        a['after_original_return'] += x.at > returned
        if old.previous.at < x.at:
            a['strict_previous'] += 1
            a['strict_previous_other_work'] += now != first
    a['distinct_openings_among_continuous'] = len(seen)
    return a


def audit(root):
    all_runs, full = Counter(), Counter()
    for r in records(root):
        counts = count(r)
        all_runs.update(counts)
        if {v['state'] for v in r['truth'] if v['time_s'] < 24} == set(range(6)):
            full.update(counts)
    check((full['records'], all_runs['records']) == (4, 12))
    for block in (full, all_runs):
        check(sum(block[k] for k in ('before_original_return', 'tied_original_return',
                                     'after_original_return')) == block['continuous'])
        check(block['continuous_get'] + block['continuous_post'] == block['continuous'])
    return dict(raw_multiset_sha256=RAW, testbed_sha256=SOURCE, lag_ns=LAG,
                six_phase=full, all_runs=all_runs)


if __name__ == '__main__':
    check(len(sys.argv) in (2, 3) and sys.argv[2:] in ([], ['--write']))
    result = json.dumps(audit(Path(sys.argv[1])), indent=2, sort_keys=True) + '\n'
    if sys.argv[2:]:
        DEST.write_text(result, encoding='utf-8', newline='\n')
    check(DEST.read_text(encoding='utf-8') == result)
    print('Verified', DEST.name)
