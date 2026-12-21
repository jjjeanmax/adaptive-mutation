"""Reconcile prefix observations, transfers and final files without policy labels."""
from hashlib import sha256
from pathlib import Path

from .eve_journals import _PARTS, _stream
from .eve_purpose_journals import _IDS, _load, _new, _require, _same


def audit(folder: Path, rows: list[dict], sizes=None) -> dict[str, dict]:
    """Use one INTERNAL timeline and a separate DMZ clock for the source."""
    _require(isinstance(rows, list) and rows, 'expected a nonempty series of tasks')
    if sizes is None:
        sizes = [(2, 1)] * (len(rows) // 2)
    _require(isinstance(sizes, list) and all(
        isinstance(entry, (tuple, list)) and len(entry) == 2 and type(entry[0]) is int
        and entry[0] in (1, 2) and type(entry[1]) is int and 0 <= entry[1] <= entry[0]
        for entry in sizes), 'invalid planned group composition')
    _require(sum(size for size, _ in sizes) == len(rows), 'wrong task count for planned groups')
    source = _stream(folder / 'source.jsonl', 'source')
    logs = {name: _load(folder / f'{name}.jsonl') for name in ('enroll', 'probe', 'journal', 'final')}
    sequence = dict.fromkeys(logs, 0)
    last = 0

    def take(name, expected):
        nonlocal last
        _require(logs[name], f'missing {name} row')
        event = logs[name].popleft()
        _require(isinstance(event, dict) and type(event.get('local_ns')) is int
                 and event['local_ns'] > 0 and event['local_ns'] >= last, 'invalid INTERNAL clock order')
        last = event['local_ns']
        sequence[name] += 1
        _same(event, dict(expected, local_ns=last, seq=sequence[name]), name)
        return event

    identifiers, challenges, nonces = set(), set(), set()
    outcomes, retained = {}, []
    offset = 0
    for size, retain_count in sizes:
        group = rows[offset:offset+size]
        offset += size
        uses, modes = [], []
        for lane, row in enumerate(group):
            _require(isinstance(row, dict) and type(row.get('lane', lane)) is int
                     and row.get('lane', lane) == lane, 'invalid lane order')
            req, case, parts = row.get('request'), row.get('condition'), row.get('parts')
            _require(isinstance(req, dict) and req.keys() == {*_IDS, 'resource'}
                     and req['resource'] in ('directory', 'file') and row.get('mode') == 'both'
                     and isinstance(case, str) and case and isinstance(parts, list)
                     and 1 <= len(parts) <= 3 and ('undelivered' not in row or len(parts) < 3),
                     'invalid request, placement or missing public prefix')
            if lane == 0:
                _new(req['session'], identifiers)
            else:
                _require(case == group[0]['condition'] and all(req[k] == group[0]['request'][k]
                         for k in ('session', 'resource')), 'mixed group')
            for name in _IDS[1:]:
                _new(req[name], identifiers)
            _require(logs['enroll'] and isinstance(logs['enroll'][0], dict), 'missing enrollment')
            use = logs['enroll'][0].get('use')
            _require(use in ('tally', 'retain'), 'invalid enrolled use')
            switched = case == 'switch' or case.startswith('switch_')
            early = ('retain' if use == 'tally' else 'tally') if switched else use
            take('enroll', dict(req, use=use, mode='both', early=early))
            if 'reservation' in row:
                _same(row['reservation'], dict(consumer=req['consumer'], ticket=req['ticket'],
                      stream='count' if use == 'tally' else 'buffer'), 'original reservation')
            uses.append(use)
            modes.append(early)
        _require(uses.count('retain') == retain_count, 'enrollment differs from planned composition')

        for part in range(1, 4):
            for row in group:
                delivered = len(row['parts']) >= part
                if not delivered and (part != len(row['parts']) + 1 or 'undelivered' not in row):
                    continue
                req = row['request']
                transfer = row['parts'][part-1] if delivered else row['undelivered']
                _require(isinstance(transfer, dict) and source, 'missing source or transfer')
                origin = source.popleft()
                _new(origin['nonce'], nonces)
                _same(transfer.get('source'), origin, 'source copy')
                data = _PARTS[req['resource']][part-1]
                fragment = dict(part=part, sha256=sha256(data).hexdigest(), nonce=origin['nonce'])
                base = {k: req[k] for k in ('session', 'task', 'operation', 'resource')}
                _same(origin, dict(base, **fragment, role='source', seq=origin['seq'],
                                   local_ns=origin['local_ns']), 'source')
                if delivered:
                    _require(transfer.get('status', 'sent') == 'sent', 'unexpected delivery status')
                    _same(transfer.get('sink'), take('journal', dict(req, **fragment)), 'sink copy')
                else:
                    _require(transfer.get('status') == 'expired_after_read' and 'sink' not in transfer,
                             'unexpected source-only record')
            if part == 1:
                # The probe sees both first deliveries, before either continuation.
                for row, early in zip(group, modes, strict=True):
                    req = row['request']
                    challenge = row.get('challenge')
                    _new(challenge, challenges)
                    prefix = _PARTS[req['resource']][0]
                    observed = take('probe', dict(req, challenge=challenge,
                        nonce=row['parts'][0]['sink']['nonce'],
                        buffer_sha256=sha256(prefix).hexdigest() if early == 'retain' else None,
                        counted_bytes=len(prefix) if early == 'tally' else None))
                    _same(row.get('probe'), observed, 'probe copy')

        for row, use in zip(group, uses, strict=True):
            req, count = row['request'], len(row['parts'])
            payload = b''.join(_PARTS[req['resource']][:count])
            stored = use == 'retain' and count == 3
            info = dict(operation=req['operation'], bytes=len(payload), sha256=sha256(payload).hexdigest())
            outcomes[req['operation']] = take('final', dict(req, **info, parts=count, use=use, stored=stored))
            if stored:
                retained.append(info)

    _require(not source and not any(logs.values()), 'unaccounted peer records')
    files = _load(folder / 'stored.jsonl')
    for actual, expected in zip(files, sorted(retained, key=lambda x: x['operation']), strict=True):
        _same(actual, expected, 'retained object')
    return outcomes
