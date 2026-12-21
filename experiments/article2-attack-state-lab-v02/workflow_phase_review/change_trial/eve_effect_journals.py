"""Reconcile conditional third transfers and independently recorded recipient outcomes."""
from hashlib import sha256
import json
from pathlib import Path

from .eve_journals import _numbers, _PARTS, _SINKS, _stream, _unique


def _outcomes(path):
    try:
        with path.open('rb') as journal:
            return [json.loads(line.decode('utf-8'), object_pairs_hook=_unique) for line in journal]
    except OSError as exc:
        raise ValueError(f'cannot read {path.name}') from exc


def _check(outcome, receipts, earliest):
    """Rebuild the local object, including partial objects, from verified fragments."""
    first = receipts[0]
    parts = [r['part'] for r in receipts]
    data = b''.join(_PARTS[first['resource']][n - 1] for n in parts)
    expected = {k: first[k] for k in ('session', 'task', 'operation', 'resource', 'role')}
    expected.update(parts=parts, complete=parts == [1, 2, 3], sha256=sha256(data).hexdigest())
    if not (isinstance(outcome, dict) and type(outcome.get('local_ns')) is int
            and outcome['local_ns'] >= earliest and type(outcome.get('complete')) is bool
            and outcome == dict(expected, local_ns=outcome['local_ns'])
            and all(type(n) is int for n in outcome['parts'])):
        raise ValueError('incorrect or mistimed recipient outcome')
    return outcome['local_ns']


def _recipient(folder, peer, receipts, completed):
    # Each recipient writes a result synchronously after part 3, then closes
    # every locally observed operation in insertion order at end of input.
    results = _outcomes(folder / f'{peer}_results.jsonl')
    if len(results) != sum(r['part'] == 3 for r in receipts):
        raise ValueError('wrong recipient result count')
    pending = iter(results)
    grouped = {}
    last = 0
    for r in receipts:
        if r['local_ns'] < last:
            raise ValueError('receipt precedes previous local result')
        last = r['local_ns']
        parts = grouped.setdefault(r['operation'], [])
        parts.append(r)
        if r['part'] == 3:
            last = _check(next(pending), parts, last)
    closed = _outcomes(folder / f'{peer}_closed.jsonl')
    for (op, parts), outcome in zip(grouped.items(), closed, strict=True):
        last = _check(outcome, parts, last)
        if outcome['complete']:
            if completed[op] is not None:
                raise ValueError('multiple complete recipients')
            completed[op] = outcome['role']


def verify_effect(folder: Path, rows: list[dict]) -> tuple[dict[str, tuple[str, ...]], dict[str, str | None]]:
    """Return received routes and the recipient of each complete object, if any."""
    streams = {(lane, role): _stream(folder / f'{role}{lane}.jsonl', role)
               for lane in (0, 1) for role in ('source', *_SINKS)}
    receipts = {key: tuple(records) for key, records in streams.items() if key[1] in _SINKS}
    destinations = {}
    for (lane, role), records in receipts.items():
        for r in records:
            if r['nonce'] in destinations:
                raise ValueError('duplicate recipient nonce')
            destinations[r['nonce']] = lane, role
    routes = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError('invalid trial row')
        lane, op, resource = row.get('lane'), row.get('operation'), row.get('resource')
        hold, transfers = row.get('hold'), row.get('transfers')
        if not (type(lane) is int and lane in (0, 1) and isinstance(op, str) and op not in routes
                and isinstance(resource, str) and resource in _PARTS and type(hold) is bool
                and isinstance(transfers, list) and len(transfers) == (2 if hold else 3)):
            raise ValueError('invalid operation or transfer count')
        actual = []
        for part, transfer in enumerate(transfers, 1):
            if not streams[lane, 'source'] or not isinstance(transfer, dict):
                raise ValueError('missing source record or invalid transfer')
            source = streams[lane, 'source'].popleft()
            nonce = source['nonce']
            peer = destinations.pop(nonce, None)
            if peer is None or peer[0] != lane or not streams[peer]:
                raise ValueError('missing, reused or misrouted nonce')
            sink = streams[peer].popleft()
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
    completed = dict.fromkeys(routes)
    for (lane, role), records in receipts.items():
        _recipient(folder, f'{role}{lane}', records, completed)
    return routes, completed
