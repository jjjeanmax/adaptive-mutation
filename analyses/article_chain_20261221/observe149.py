"""Private, passive 149B stream. No reference labels, policy or network I/O.

Use python -B observe149.py UNCERTAINTY_NS. Supply each completed group
only AFTER recording the masks for its intake. A valid input prefix can
produce masks before a later malformed group is rejected. Reject incomplete
runs for confirmation. Receipt timestamps come only from the actual consumer.
"""
import json
import sys

import request139
from phase_request_tasks import Assignment, Call, Scope, Query, Completion, Witness, valid
from phase_request_deferred import DeferredTasks
from review149 import _rows, _reject

COMMON = {'request', 'session', 'task', 'version'}
CALL = COMMON | {'before', 'resource', 'method', 'service'}


def ns(x):
    if type(x) is not int or x < 0:
        _reject()
    return x


def strict(row, fields):
    if type(row) is not dict or row.keys() != fields:
        _reject()


def opaque(value):
    if (type(value) is not str or not 1 <= len(value) <= 128 or
            not value.isascii() or not all(c.isalnum() or c in '-_' for c in value)):
        _reject()
    return value


def call(row):
    strict(row, CALL)
    scope = Scope(opaque(row['session']), opaque(row['task']), row['version'])
    q = Query(opaque(row['request']), opaque(row['before']), row['resource'], row['method'])
    entry = Call(scope, q, row['service'])
    if not valid(entry):
        _reject()
    return entry


def assignment(row):
    strict(row, CALL | {'received', 'expires'})
    return Assignment(call({k: row[k] for k in CALL}), ns(row['received']), ns(row['expires']))


def confirmation(row, queries, at, delivered):
    strict(row, {'request', 'after', 'status', 'witness'})
    query = queries[opaque(row['request'])]
    status = row['status']
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        _reject()
    after = opaque(row['after'])
    done = Completion(query, after, 200 if status is None else status, status is not None)
    proof = row['witness']
    if proof is not None:
        strict(proof, {'source', 'success', 'received'})
        if (proof['source'] not in ('auth', 'flow') or type(proof['success']) is not bool
                or ns(proof['received']) > delivered
                or (proof['source'] == 'auth' and query.method != 'POST')):
            _reject()
        # 143C represents a whole group at intake time. Do not move a
        # later corroboration backwards onto that timestamp.
        if proof['received'] > at:
            _reject()
        proof = Witness(query, after, proof['received'], proof['source'], proof['success'])
    return done, proof


def parse(raw):
    rows = _rows(raw)
    if len(rows) != 1:
        _reject()
    return rows[0]


def run(source, sink, uncertainty_ns):
    """Emit each group before reading its completions, one stream per namespace."""
    state = DeferredTasks(*request139.models(), uncertainty_ns=ns(uncertainty_ns))
    previous = None
    groups = 0
    source = iter(source)
    for raw in source:
        entry = parse(raw)
        strict(entry, {'at', 'calls', 'assignments'})
        at = ns(entry['at'])
        if previous is not None and at <= previous + state.margin:
            _reject()
        if (type(entry['calls']) is not list or type(entry['assignments']) is not list
                or not 1 <= len(entry['calls']) <= 4096):
            _reject()
        calls = [call(item) for item in entry['calls']]
        early = [assignment(x) for x in entry['assignments']]
        if any(x.received >= at for x in early):
            _reject()
        answers = state.begin(at, calls, early)
        if not state.valid:
            _reject()
        for c, decision in zip(calls, answers, strict=True):
            record = dict(c.scope._asdict(), request=c.query.request, at=at,
                          mask=decision.mask, bound=decision.bound)
            sink.write(json.dumps(record, sort_keys=True, separators=(',', ':')) + '\n')
        sink.flush()
        close = parse(next(source, b''))
        strict(close, {'at', 'delivered', 'results', 'corroborations'})
        previous = ns(close['delivered'])
        if (ns(close['at']) != at or previous < at or type(close['results']) is not list
                or type(close['corroborations']) is not list):
            _reject()
        index = {x.query.request: x.query for x in calls}
        done = [confirmation(x, index, at, previous) for x in close['results']]
        if len(done) != len(index) or {d.query.request for d, _ in done} != set(index):
            _reject()
        late = [assignment(x) for x in close['corroborations']]
        if any(x.received > previous for x in late):
            _reject()
        state.finish(done, complete=True, corroborations=late)
        if not state.valid:
            _reject()
        groups += 1
    if not groups:
        _reject()


def main(argv):
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        run(sys.stdin.buffer, sys.stdout, int(argv[0]))
    except (ValueError, KeyError, TypeError, RecursionError, OSError, OverflowError):
        print('Invalid or incomplete observation stream.', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
