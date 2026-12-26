"""Online extension of the passive 186 reader, without access to labels.

Usage: python -B observe191.py U_NS MANDATE_ORIGIN OWNER_ORIGIN EXECUTOR_ORIGIN
The holder authenticates the three feeds and supplies the current admission
binding separately from their records. See REPORT191.md for the input contract.
"""
import json
import sys

import observe186 as old
from observe186 import wire, require, pack
from phase_request_composition import Binding, Origins, Snapshot, Variant, estimate
from phase_request_history import ALL
from phase_request_tasks import valid

SCOPE = {'actor', 'recipient', 'environment'}
SNAPSHOT = {'origin', 'binding', 'issued', 'received', 'expires', 'status', 'variants'}


def variant(row):
    wire.strict(row, {'edition', 'parts'})
    require(type(row['parts']) is list and all(
        type(item) is list and len(item) == 3 for item in row['parts']))
    parts = frozenset(tuple(x) for x in row['parts'])
    require(len(parts) == len(row['parts']))
    return Variant(row['edition'], parts)


def snapshot(row):
    wire.strict(row, SNAPSHOT)
    raw = row['binding']
    wire.strict(raw, wire.CALL | SCOPE)
    binding = Binding(wire.call({k: raw[k] for k in wire.CALL}),
                      **{k:raw[k] for k in SCOPE})
    require(type(row['variants']) is list)
    variants = frozenset(map(variant, row['variants']))
    require(len(variants) == len(row['variants']))
    return Snapshot(row['origin'], binding, row['issued'], row['received'],
                    row['expires'], row['status'], variants)


def infer(entry, mask, evidence, origins, at, u):
    if not valid(entry):
        return ALL, 'unbound'
    try:
        wire.strict(evidence, SCOPE | {'snapshots'})
        records = evidence['snapshots']
        require(type(records) is list)
        binding = Binding(entry, **{k:evidence[k] for k in SCOPE})
        timely = [snapshot(x) for x in records if
                  type(x) is not dict or wire.ns(x.get('received')) <= at]
    except (ValueError, KeyError, TypeError):
        return ALL, 'invalid'
    return estimate(mask, binding, origins, timely, at=at, uncertainty=u)


class Tasks(old.Tasks):
    def __init__(self, u):
        super().__init__(u)
        self.subjects = {}

    def group(self, at, calls, assignments, bits):
        # Decide eligibility before projecting any history. One mixed or
        # unconfirmed group breaks continuity for that task version only.
        subjects = {}
        broken = set()
        self.reasons = {}
        for entry in calls:
            rid = entry.query.request
            if rid not in self.evidence:
                reason = 'missing'
            else:
                _, reason = infer(entry, ALL, self.evidence[rid], self.origins,
                                  at, self.uncertainty_ns)
            self.reasons[rid] = reason
            if reason == 'supported':
                subject = tuple(self.evidence[rid][k] for k in sorted(SCOPE))
                if subjects.setdefault(entry.scope, subject) != subject:
                    broken.add(entry.scope)
            else:
                broken.add(entry.scope)
        for scope, subject in subjects.items():
            if self.subjects.get(scope) != subject or scope in broken:
                self.states.pop(scope, None)
        baseline = super().group(at, calls, assignments, bits)
        broken.update(c.scope for c in calls if c.query.request not in baseline)
        self.discard = broken
        self.subjects.update(subjects)
        answers = {}
        for entry in calls:
            rid = entry.query.request
            if rid not in baseline:
                self.reasons[rid] = 'unassigned'
            elif entry.scope in broken:
                if self.reasons[rid] == 'supported':
                    self.reasons[rid] = 'incomplete_group'
            else:
                answers[rid] = baseline[rid]
        self.evidence = None
        return answers

    def close(self, calls, links, at, delivered, late):
        super().close(calls, links, at, delivered, late)
        for scope in self.discard:
            self.states.pop(scope, None)
            self.subjects.pop(scope, None)
        self.discard.clear()

    def retire(self, scope):
        self.subjects.pop(scope, None)
        super().retire(scope)


def run(source, sink, u, origins):
    state = Tasks(u)
    state.origins = origins

    def feed():
        for i, raw in enumerate(source):
            if i % 2:
                yield raw
                continue
            row = wire.parse(raw)
            require(type(row) is dict)
            evidence = row.pop('evidence', {})
            require(type(evidence) is dict and type(row.get('calls')) is list
                    and evidence.keys() <= {r['request'] for r in row['calls']})
            state.evidence = evidence
            yield pack(row) + b'\n'

    class Writer:
        def write(self, line):
            row = json.loads(line)
            row['reason'] = state.reasons[row['request']]
            sink.write(json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n')

        def flush(self):
            sink.flush()

    return old.run(feed(), Writer(), u, task_type=lambda _:state)


if __name__ == '__main__':
    run(sys.stdin.buffer, sys.stdout, int(sys.argv[1]), Origins(*sys.argv[2:]))
