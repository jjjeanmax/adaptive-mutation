"""Shared prefix checks for the approval49 fixture. No case, role or outcome input."""
from hashlib import sha256
from pathlib import Path
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'closed_loop'))
try:
    from approval49 import observer
    from reservation import monitor
    from reservation.sink import check
finally:
    sys.path.pop(0)


def identifier(value):
    check(type(value) is str and UUID(value).version == 4 and UUID(value).hex == value)


def digest(s):
    return sha256(s.encode('utf-8')).hexdigest()


def service(op, data, stamp):
    """The service and its envelope share one clock. Do not compare it with tick."""
    check(type(data) is dict and set(data) == {
        'request', 'reply', 'opened', 'start', 'cut', 'secondary'})
    observer.service_binding(op, data)
    check(data['cut'] <= stamp)
    request, reply = data['request'], data['reply']
    fields = request['fields']
    check(type(fields) is list and len(fields) == 1)
    field = fields[0]
    check(field in ('items', 'access', 'channel', 'content'))
    src = {'items':'edge', 'access':'edge', 'channel':'other', 'content':'local'}[field]
    channel = request['channel']
    if field == 'channel':
        identifier(channel)
        check(channel != op)
    else:
        check(channel is None)
    route = dict(id=op, src=src, dst='store', channel=channel)
    check(request == dict(route, fields=[field]))
    items = {'items':['entry'], 'content':['sample']}.get(field)
    access = True if field == 'access' else None
    check(reply['access'] is access and reply == dict(route, items=items, access=access))
    if field != 'content':
        return
    # In this specific service the stored sample is a digest string. Its
    # digest in a return record and its actual value in a hit list differ.
    returned, used = data['secondary']
    key, sample = digest('entry'), digest(op + '/sample')
    body = digest(sample)
    check(returned == dict(id=op, part=1, key_digest=key,
                           body_digest=body, returned_ns=returned['returned_ns']))
    read = dict(id=op, part=1, used_ns=used['used_ns'])
    lookup = dict(read, query_digest=key, matches=[sample], stored_digest=None, object_id=None)
    write = dict(read, query_digest=None, matches=None, stored_digest=body, object_id='copy')
    check(used == lookup or used == write)


def validate(who, records, packet, tick, seed, extended):
    check(type(seed) is int and 0 <= seed < 2**30)
    check(type(records) is list and len(records) == 3)
    for row in records:
        check(type(row) is dict and set(row) == {'sent','arrived','peer','ticket','reply'})
        msg = row['reply']
        check(type(msg) is dict and set(msg) == {'identity','kind','ticket','stamp','answer'})
        check(type(msg['stamp']) is int and msg['stamp'] > 0)
        identifier(row['ticket'])
    monitor.check_inputs(who, records, tick)
    item = records[1]['reply']['answer']
    check(type(item['latency']) is int and item['latency'] >= 0)
    # monitor.check_inputs verifies order and values. Also exclude 200.0.
    check(all(type(r[-1]) is int for r in item['history'] + item['refresh']))
    service(who['operation'], item['service'], records[1]['reply']['stamp'])
    check(type(packet) is dict and 'movements' in packet
          and set(packet) <= {'history','movements'})
    # History must not affect either baseline. For extended policies validate
    # present evidence even on the conflict branch of the frozen estimator.
    if extended and packet.get('history') is not None:
        target = item['target']
        moves = packet['movements']
        short = observer.base.shortage(moves, target) if moves is not None else None
        observer.destination(packet['history'], who, target,
                             records[0]['reply']['answer']['grant'], short, moves)


def estimate(who, window, tick):
    policy = None
    try:
        arm, seed, records, packet = window
        check(arm in ('phase','observable','ledger_phase','ledger_direct','static'))
        policy = arm
        validate(who, records, packet, tick, seed, arm in ('ledger_phase','ledger_direct'))
        return observer.estimate(who, (arm, seed, records, packet), tick)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        return dict(valid=False, phases=list(monitor.PHASES), mechanism=None,
                    dependency=None, reason='invalid_prefix', facts=None, selected='a0',
                    policy=policy, evidence='invalid_prefix')
