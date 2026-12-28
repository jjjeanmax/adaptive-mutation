"""Replay a real history of approvals. Prospective requests are hypothetical."""
import csv
from collections import defaultdict, Counter
from itertools import groupby
import io
import json
from pathlib import Path
import sys

from rights import ledger

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'experiments/article2-attack-state-lab-v02'))
import phase_party_binding as m


def pairs(rows, summary):
    events = defaultdict(dict)
    if next(rows) != ledger.HEADER:
        raise ValueError('history header')
    for action, target, login, request, authorization in rows:
        a, b = ledger.second(request), ledger.second(authorization)
        if not target.strip() or not login.strip() or a is None or b is None or a > b:
            summary['discarded'] += 1
            continue
        timeline = events[target]
        point = b, login
        timeline[point] = timeline.get(point, 0) | ledger.ACTIONS[action]
    for timeline in events.values():
        members = set()
        picked = set()
        for stamp, part in groupby(sorted(timeline), key=lambda x: x[0]):
            changes = {login: timeline[stamp, login] for _, login in part}
            losses = [p for p, status in changes.items() if status == 2 and p in members]
            summary['transitions'] += len(losses)
            removed = {p for p, status in changes.items() if status != 1 and p in members}
            members.difference_update(removed)
            if losses and members:
                summary['with_neighbor'] += len(losses)
                neighbor = min(members)
                for login in losses:
                    if login not in picked:
                        summary['selected_targets'] += not picked
                        picked.add(login)
                        summary['selected_pairs'] += 1
                        candidates = {login, neighbor}
                        yield (login, neighbor, candidates & (members | removed),
                               candidates & members)
            members.update(p for p, status in changes.items() if status == 1)


def replay(path):
    counts = Counter()
    measures = {k: Counter() for k in ('full', 'owner_lost', 'both_lost', 'size')}
    raw = ledger.history(path)
    for i, (former, active, prior, current) in enumerate(pairs(csv.reader(
            io.StringIO(raw.decode('utf8'))), counts), 1):
        # Local bijection. The pair selects the two possible parties. No
        # individual or timestamp is output. Indices do not convey status.
        index = {p: n for n, p in enumerate(sorted((former, active)), 1)}
        a, b = index[active], index[former]
        key = (1, i, 1, 1, 1, 1, 1)
        def doc(role, rev, parties):
            return m.Witness(role, rev, True, m.info.Observation(
                key, 1, 2, 20, tuple((0, person) for person in sorted(parties))))
        task = doc('instruction', 1, (a, b))
        old = doc('owner', 1, (index[p] for p in prior))
        new = doc('owner', 2, (index[p] for p in current))
        for side, person, target in [('active', a, m.WITHIN), ('former', b, m.OVER)]:
            route = doc('routing', 1, (person,))
            for mode, version, policy in [('full', 2, new), ('owner_lost', 2, old),
                                          ('both_lost', 1, old), ('size', 2, new)]:
                snap = m.Snapshot(key, (1, version, 1), task, policy, route)
                answer = m.assess(snap, 0, 3, 4)
                value = answer.owner
                if mode == 'size':
                    value = (m.WITHIN if len(route.observation.data) <=
                             len(policy.observation.data) else m.OVER)
                label = 'correct' if value == target else (
                    'unknown' if value == m.UNKNOWN else 'error')
                measures[mode][side + '_' + label] += 1
    return dict(counts=counts, measures=measures)


if __name__ == '__main__':
    print(json.dumps(replay(sys.argv[1]), indent=2, sort_keys=True))
