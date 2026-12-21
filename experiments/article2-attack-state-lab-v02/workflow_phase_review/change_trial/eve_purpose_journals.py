"""Verify grouped transfers and retained fixture bytes independently of the policy."""
from collections import deque
from hashlib import sha256
import json
from pathlib import Path

from .eve_journals import _PARTS, _UUID4, _stream, _unique


_IDS = ('session', 'task', 'operation', 'consumer', 'ticket')


def _require(ok, message):
    if not ok:
        raise ValueError(message)


def _load(path):
    try:
        with path.open('rb') as f:
            return deque(json.loads(line.decode('utf-8'), object_pairs_hook=_unique) for line in f)
    except OSError as exc:
        raise ValueError(f'cannot read {path.name}') from exc


def _same(actual, expected, name):
    # All journal objects are flat. Do not equate 1, True and 1.0.
    _require(isinstance(actual, dict) and actual == expected
             and all(type(actual[k]) is type(v) for k, v in expected.items()), f'{name} mismatch')


def _new(value, seen):
    _require(isinstance(value, str) and _UUID4.fullmatch(value) and value not in seen,
             'invalid or repeated identifier')
    seen.add(value)


def audit(folder: Path, rows: list[dict], *, sizes=None) -> dict[str, dict]:
    """Verify each planned (task count, retain count) against closed guest journals."""
    _require(rows, 'expected a nonempty series of tasks')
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
        row = logs[name].popleft()
        _require(isinstance(row, dict) and type(row.get('local_ns')) is int
                 and row['local_ns'] > 0 and row['local_ns'] >= last, 'invalid INTERNAL clock order')
        last = row['local_ns']
        sequence[name] += 1
        _same(row, dict(expected, local_ns=last, seq=sequence[name]), name)
        return row

    identifiers, challenges, nonces = set(), set(), set()
    outcomes, retained = {}, []
    offset = 0
    for size, retain_count in sizes:
        group = rows[offset:offset+size]
        offset += size
        uses = []
        for lane, row in enumerate(group):
            _require(isinstance(row, dict) and type(row.get('lane', lane)) is int
                     and row.get('lane', lane) == lane, 'invalid lane order')
            req, mode, parts = row.get('request'), row.get('mode'), row.get('parts')
            _require(isinstance(req, dict) and req.keys() == {*_IDS, 'resource'}
                     and req['resource'] in ('directory', 'file') and mode in ('direct', 'both', 'deferred')
                     and isinstance(parts, list) and len(parts) <= 3
                     and ('undelivered' not in row or len(parts) < 3), 'invalid request or placement')
            if lane == 0:
                _new(req['session'], identifiers)
            else:
                _require(mode == group[0]['mode'] and all(req[k] == group[0]['request'][k]
                         for k in ('session', 'resource')), 'mixed group')
            for name in _IDS[1:]:
                _new(req[name], identifiers)
            _require(logs['enroll'] and isinstance(logs['enroll'][0], dict), 'missing enrollment')
            use = logs['enroll'][0].get('use')
            _require(use in ('tally', 'retain'), 'invalid enrolled use')
            take('enroll', dict(req, use=use, mode=mode))
            if 'reservation' in row:
                _same(row['reservation'], dict(consumer=req['consumer'], ticket=req['ticket'],
                      stream='count' if use == 'tally' else 'buffer'), 'original reservation')
            uses.append(use)
        _require(uses.count('retain') == retain_count, 'enrollment differs from planned composition')

        for row, use in zip(group, uses):
            probe = row.get('probe')
            _require(isinstance(probe, dict), 'missing probe')
            _new(probe.get('challenge'), challenges)
            _require(row.get('challenge', probe['challenge']) == probe['challenge'], 'probe challenge mismatch')
            allocated = row['mode'] == 'both' or (row['mode'] == 'direct' and use == 'retain')
            observed = take('probe', dict(row['request'], challenge=probe['challenge'], allocated=allocated))
            _same(probe, observed, 'probe copy')

        for part in range(1, 4):
            for row in group:
                delivered = len(row['parts']) >= part
                if not delivered and (part != len(row['parts']) + 1 or 'undelivered' not in row):
                    continue
                req = row['request']
                transfer = row['parts'][part - 1] if delivered else row['undelivered']
                _require(isinstance(transfer, dict) and source, 'missing source or transfer')
                origin = source.popleft()
                _new(origin['nonce'], nonces)
                _same(transfer.get('source'), origin, 'source copy')
                data = _PARTS[req['resource']][part - 1]
                fragment = dict(part=part, sha256=sha256(data).hexdigest(), nonce=origin['nonce'])
                base = {k: req[k] for k in ('session', 'task', 'operation', 'resource')}
                _same(origin, dict(base, **fragment, role='source', seq=origin['seq'],
                                   local_ns=origin['local_ns']), 'source')
                if delivered:
                    _same(transfer.get('sink'), take('journal', dict(req, **fragment)), 'sink copy')
                else:
                    _require(transfer.get('status') == 'expired_after_read' and 'sink' not in transfer,
                             'unexpected source-only record')

        for row, use in zip(group, uses):
            req, count = row['request'], len(row['parts'])
            payload = b''.join(_PARTS[req['resource']][:count])
            stored = use == 'retain' and count > 0
            info = dict(operation=req['operation'], bytes=len(payload), sha256=sha256(payload).hexdigest())
            outcomes[req['operation']] = take('final', dict(req, **info, parts=count, use=use, stored=stored))
            if stored:
                retained.append(info)

    _require(not source and not any(logs.values()), 'unaccounted peer records')
    files = _load(folder / 'stored.jsonl')
    for actual, expected in zip(files, sorted(retained, key=lambda x: x['operation']), strict=True):
        _same(actual, expected, 'retained object')
    return outcomes
