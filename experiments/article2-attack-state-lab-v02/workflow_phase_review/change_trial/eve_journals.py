"""Reconcile trial transfers with the six independent peer streams, offline."""
from collections import deque
from hashlib import sha256
import json
from pathlib import Path
import re


_IDS = ('session', 'task', 'operation', 'nonce')
_UUID4 = re.compile(r'[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}')
_FIELDS = {*_IDS, 'resource', 'part', 'role', 'sha256', 'local_ns', 'seq'}
_SINKS = ('service', 'exercise')
_PARTS = {'directory': (b'part0', b'part1', b'part2'),
          'file': tuple(bytes(range(i, i + 64)) for i in (0, 64, 128))}


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate journal field')
    return obj


def _numbers(record):
    # Equality alone would allow True or 1.0 instead of the integer 1.
    return isinstance(record, dict) and all(type(record.get(k)) is int for k in ('part', 'local_ns', 'seq'))


def _stream(path, role):
    records = deque()
    previous = 0
    try:
        with path.open('rb') as journal:
            for seq, line in enumerate(journal, 1):
                record = json.loads(line.decode('utf-8'), object_pairs_hook=_unique)
                if not (_numbers(record) and record.keys() == _FIELDS and record['role'] == role
                        and record['seq'] == seq and record['local_ns'] > 0 and record['local_ns'] >= previous
                        and all(isinstance(record[k], str) and _UUID4.fullmatch(record[k]) for k in _IDS)):
                    raise ValueError(f'invalid peer record or local order in {path.name} line {seq}')
                previous = record['local_ns']
                records.append(record)
    except OSError as exc:
        raise ValueError(f'cannot read {path.name}') from exc
    return records


def verify_journals(folder: Path, rows: list[dict]) -> dict[str, tuple[str, ...]]:
    """Return observed routes in part order. Peer clocks need no common origin."""
    streams = {(lane, role): _stream(folder / f'{role}{lane}.jsonl', role)
               for lane in (0, 1) for role in ('source', *_SINKS)}
    routes = {}
    seen = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('invalid trial row')
        lane, op, resource = row.get('lane'), row.get('operation'), row.get('resource')
        transfers = row.get('transfers')
        if not (type(lane) is int and lane in (0, 1) and isinstance(op, str) and op not in routes
                and isinstance(resource, str) and resource in _PARTS
                and isinstance(transfers, list) and len(transfers) == 3):
            raise ValueError('invalid or duplicate trial operation')
        actual = []
        for part, transfer in enumerate(transfers, 1):
            pending = streams[lane, 'source']
            if not pending or not isinstance(transfer, dict):
                raise ValueError('missing source record or invalid transfer')
            source = pending.popleft()
            nonce = source['nonce']
            if nonce in seen:
                raise ValueError('reused transfer nonce')
            seen.add(nonce)
            # Match the actual receiving process by nonce, without using the planned route.
            matches = [streams[lane, role] for role in _SINKS
                       if streams[lane, role] and streams[lane, role][0]['nonce'] == nonce]
            if len(matches) != 1:
                raise ValueError('missing, ambiguous or out-of-order delivery')
            sink = matches[0].popleft()
            expected = dict(session=row.get('session'), task=row.get('task'), operation=op, nonce=nonce,
                            resource=resource, part=part, sha256=sha256(_PARTS[resource][part - 1]).hexdigest())
            for key, record in (('source', source), ('sink', sink)):
                if not (_numbers(transfer.get(key)) and transfer[key] == record
                        and all(record[k] == value for k, value in expected.items())):
                    raise ValueError(f'{key} journal mismatch for operation {op} part {part}')
            actual.append(sink['role'])
        routes[op] = tuple(actual)
    if any(streams.values()):
        raise ValueError('unaccounted peer records')
    return routes
