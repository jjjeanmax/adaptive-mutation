"""Reconstruct each task from the controller calls and the service's own replies."""
from hashlib import sha256
import re


_UUID = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
_STEPS = ('begin', 'current', 'read', 'read', 'read') * 2 + ('close',)
_FIELDS = {'op', 'session', 'task', 'nonce'}


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _same(record, expected, seq):
    # Flat JSON objects. Numeric equality must not admit booleans or floats.
    _require(type(record) is dict and record == expected
             and all(type(record[k]) is type(v) for k, v in expected.items()),
             f'wrong response at call {seq}')


def verify(calls, journal, *, with_inspection=False, with_recheck=False):
    """Audit the original serial order, without comparing clocks across machines."""
    _require(type(calls) is list and type(journal) is list and calls and len(calls) == len(journal),
             'empty or unmatched call and reply journals')
    sessions, steps, active = {}, {}, {}
    seen = set()
    steps_for_task = (('begin', 'current', 'inspect', 'read', 'read', 'read') * 2 + ('close',)
                      if with_inspection else _STEPS)
    if with_recheck:
        # A second inspection can fall before the first or after the last read.
        # The trial replay verifies which position was required by the schedule.
        steps_for_task = ('begin','current','inspect',None,None,None,None)*2+('close',)
    extra_inspections = set()
    operations = reads = host = guest = 0

    def fresh(value):
        _require(type(value) is str and _UUID.fullmatch(value) and value not in seen,
                 'invalid or reused UUID')
        seen.add(value)

    for seq, (call, record) in enumerate(zip(calls, journal), 1):
        _require(type(call) is dict and call.keys() == {'request', 'sent_ns', 'reply', 'arrived_ns'}
                 and type(record) is dict, f'invalid call or peer record at {seq}')
        sent, arrived, local = call['sent_ns'], call['arrived_ns'], record.get('local_ns')
        _require(all(type(t) is int and t > 0 for t in (sent, arrived, local))
                 and host <= sent <= arrived and guest <= local, f'clock error at {seq}')
        host, guest = arrived, local

        req = call['request']
        _require(type(req) is dict and _FIELDS <= req.keys()
                 and all(type(v) is str for v in req.values()), f'invalid request at {seq}')
        sid, task, action = req['session'], req['task'], req['op']
        if sid not in sessions:
            fresh(sid)
            sessions[sid] = set()
        if task not in sessions[sid]:
            fresh(task)
            _require(len(sessions[sid]) < 2, 'more than two tasks in a session')
            sessions[sid].add(task)
            steps[task] = 0
        fresh(req['nonce'])

        step = steps[task]
        _require(step < len(steps_for_task), 'extra action')
        expected_action = steps_for_task[step]
        if expected_action is None:
            position = step%7
            inspection = (task,step//7)
            if (position == 3 and action=='inspect') or (position == 6 and inspection not in extra_inspections):
                extra_inspections.add(inspection)
                expected_action = 'inspect'
            else:
                expected_action = 'read'
        _require(action == expected_action, f'unexpected task action at {seq}')
        fields = _FIELDS | {'resource'} if action == 'begin' else _FIELDS
        _require(req.keys() == fields, f'wrong request fields at {seq}')
        expected = dict(req, seq=seq, local_ns=local)
        if action == 'begin':
            _require(req['resource'] in ('directory', 'file'), 'invalid resource')
            token = record.get('operation')
            fresh(token)
            active[task] = dict(operation=token, resource=req['resource'], version=1 if step == 0 else 2, parts=0)
            operations += 1
        if action == 'read':
            state = active[task]
            i = state['parts']
            data = (f'part{i}'.encode('ascii') if state['resource'] == 'directory'
                    else bytes(range(64 * i, 64 * (i + 1))))
            expected['sha256'] = sha256(data).hexdigest()
            state['parts'] += 1
            reads += 1
        if action == 'close':
            del active[task]
        else:
            expected.update(active[task])
        _same(record, expected, seq)
        _same(call['reply'], expected, seq)
        steps[task] += 1

    _require(not active and all(len(tasks) == 2 for tasks in sessions.values()), 'unfinished task or session')
    return dict(calls=len(calls), sessions=len(sessions), tasks=len(steps), operations=operations, reads=reads)
