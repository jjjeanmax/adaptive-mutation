"""Audit production IAM metadata. No identities, per-task output or inferred labels."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
import hashlib
from heapq import heappop, heappush
from itertools import combinations
import json
from pathlib import Path


SHA = '946d31b5398f9e48d217614c012e97205c3924def62cf93d82a69796c2162576'
SOURCE = 'https://doi.org/10.5281/zenodo.22871318'
COLUMNS = ('event_id,timestamp,event_source,actor,session,action,action_target,action_data,'
           'os_family,os_variant,os_version,browser_family,browser_version,is_mobile,'
           'geo_ip,geo_country,geo_city').split(',')
PROVISION = 'provisioning_api'
CLOSE = ('log_out', 'close_session')


def records(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(chunk)
    if digest.hexdigest() != SHA:
        raise ValueError('different IAM-UEBA archive')
    with path.open(encoding='utf-8', newline='') as f:
        reader = csv.reader(f, strict=True)
        if next(reader) != COLUMNS:
            raise ValueError('unexpected header')
        for row in reader:
            if len(row) != len(COLUMNS):
                raise ValueError('unexpected row')
            yield row[1:7]


def intervals(sessions):
    totals = Counter()
    spans = defaultdict(list)
    for sid, events in sessions.items():
        starts = [t for t, _, _, v, _ in events if v == 'log_in']
        ends = [t for t, _, _, v, dst in events if v in CLOSE and not dst]
        actors = {a for _, _, a, _, _ in events}
        if len(actors) != 1 or len(starts) != 1:
            totals['actor_or_start_unresolved'] += 1
        elif len(ends) != 1:
            totals['multiple_self_closures' if ends else 'no_self_closure'] += 1
        elif starts[0] >= ends[0]:
            totals['same_second' if starts == ends else 'reversed'] += 1
        else:
            lo, hi = starts[0], ends[0]
            spans[next(iter(actors))].append((lo, hi, sid))
            totals['positive_span'] += 1
            totals['with_interior_events'] += any(lo < t < hi for t, *_ in events)
            totals['events_outside'] += any(t < lo or t > hi for t, *_ in events)
    overlaps = set()
    for windows in spans.values():
        for (lo, hi, left), (start, end, right) in combinations(windows, 2):
            if max(lo, start) < min(hi, end):
                totals['same_actor_overlapping_pairs'] += 1
                overlaps.update((left, right))
            elif max(lo, start) == min(hi, end):
                totals['same_actor_touching_pairs'] += 1
    totals['sessions_in_overlap'] = len(overlaps)
    return dict(totals)


def awaiting(windows):
    # Positive overlap in the recorded time axis. Ends tied with starts do
    # not count. The window is an audit construct, not an execution trace.
    counts = Counter()
    for seq in windows.values():
        opened = []
        previous_end = None
        previous_start = None
        for start, end in sorted(seq):
            while opened and opened[0] <= start:
                heappop(opened)
            counts['overlap_pairs'] += len(opened)
            counts['opened_with_others'] += bool(opened)
            if previous_end is not None:
                counts['adjacent_end_reversal'] += previous_start < start and end < previous_end
            previous_start = start
            previous_end = end
            heappush(opened, end)
            counts['peak_pending'] = max(counts['peak_pending'], len(opened))
    return dict(counts)


def earlier(candidates, logins):
    """Assess two retrospective linkage rules using strictly earlier creation times."""
    stamps = defaultdict(list)
    starts = defaultdict(list)
    for t, dst in candidates:
        stamps[t].append(dst)
    for dst, events in logins.items():
        stamps0 = [t for t, _ in events]
        t = min(stamps0)
        starts[t].append((dst, stamps0.count(t)))
    pending = {}
    totals = Counter()
    for t in sorted(set(stamps) | set(starts)):
        for dst, count in starts.get(t, ()):
            if count != 1 or dst not in pending:
                continue
            totals['compared'] += 1
            totals['single_pending'] += len(pending) == 1
            totals['last_pending_correct'] += next(reversed(pending)) == dst
            totals['maximum_pending'] = max(totals['maximum_pending'], len(pending))
        for dst, _ in starts.get(t, ()):
            pending.pop(dst, None)
        # A tie between distinct registrations would make "latest" ambiguous.
        if t in stamps:
            if len(stamps[t]) != 1:
                raise ValueError('ambiguous latest creation')
            dst = stamps[t][0]
            if dst in pending:
                raise ValueError('repeated creation')
            pending[dst] = t
    return dict(totals)


def audit(stream):
    sources = Counter()
    sessions = defaultdict(list)
    create = defaultdict(list)
    grants = defaultdict(list)
    assignments = defaultdict(list)
    logins = defaultdict(list)
    backward = 0
    last = ''
    for t, src, actor, sid, v, dst in stream:
        backward += last > t
        last = t
        sources[src] += 1
        if sid:
            sessions[sid].append((t, src, actor, v, dst))
        if v == 'log_in' and src == 'login_portal' and sid:
            logins[actor].append((t, sid))
        if v == 'create_user' and dst not in ('', 'unknown'):
            create[dst].append((t, src, actor, sid))
        if src == PROVISION and v in ('assign_role', 'assign_group') and sid:
            grants[actor, sid, dst].append(t)
            assignments[dst].append(t)

    totals = Counter()
    sessions_seen = Counter()
    groups = Counter()
    by_second = Counter()
    windows = defaultdict(list)
    candidates = []
    for dst, events in create.items():
        relevant = [e for e in events if e[1] == PROVISION]
        totals['creates'] += len(relevant)
        if not relevant:
            continue
        if len(events) != 1 or not relevant[0][3]:
            totals['ambiguous_or_no_session'] += len(relevant)
            continue
        t, _, actor, sid = relevant[0]
        sessions_seen[sid] += 1
        groups[actor, sid, t] += 1
        by_second[t] += 1
        candidates.append((t, dst))
        totals['unique'] += 1
        ts = grants.get((actor, sid, dst), ())
        if ts:
            totals['has_assignment'] += 1
            totals['first_assignment_same_second'] += min(ts) == t
            totals['first_assignment_strictly_later'] += min(ts) > t
            totals['all_assignments_same_second'] += min(ts) == max(ts) == t
        if len(ts) != len(assignments.get(dst, ())):
            totals['also_other_grant_keys'] += 1
        if dst not in logins:
            totals['no_portal_login_seen'] += 1
            continue
        initial = min(x[0] for x in logins[dst])
        if initial <= t:
            totals['first_login_not_later'] += 1
            continue
        totals['later_first_login'] += 1
        if sum(x[0] == initial for x in logins[dst]) != 1:
            totals['first_login_tie'] += 1
            continue
        login_sid = next(key for stamp, key in logins[dst] if stamp == initial)
        totals['distinct_login_session'] += login_sid != sid
        windows[actor, sid].append((t, initial))
        if ts and min(ts) >= t and max(ts) < initial:
            totals['all_grants_before_login'] += 1
            gap = datetime.fromisoformat(initial) - datetime.fromisoformat(max(ts))
            totals['at_least_two_timestamp_steps'] += gap.total_seconds() >= 2
    totals.update(dict(sessions=len(sessions_seen),
                       max_creates_per_session=max(sessions_seen.values(), default=0),
                       shared_session=sum(n for n in sessions_seen.values() if n > 1),
                       same_actor_session_second=sum(n for n in groups.values() if n > 1),
                       same_second=sum(n for n in by_second.values() if n > 1)))
    return dict(sources=dict(sources), reverse_steps=backward, rows=sum(sources.values()),
                portal_actors=len(logins),
                sessions=len(sessions), session_intervals=intervals(sessions),
                provision=dict(totals), awaiting=awaiting(windows),
                before_login=earlier(candidates, logins))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('csv', type=Path)
    parser.add_argument('--write', action='store_true')
    ns = parser.parse_args()
    data = dict(source=SOURCE, sha256=SHA, **audit(records(ns.csv)))
    report = Path(__file__).with_suffix('.json')
    if ns.write:
        with report.open('w', encoding='utf-8', newline='\n') as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write('\n')
    elif json.loads(report.read_text(encoding='utf-8')) != data:
        raise ValueError('summary mismatch')
    print(json.dumps(data, indent=2, sort_keys=True))
