"""Reconstruct the T receiver envelopes after the seal, before joining labels.

The only cross-request witness available to the gap estimators is the
preceding service operation on the same job, as of this decision's cutoff.
No status, identity of the worker, or time from a later call enters a mask.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'))
from phase_request_exclusions import Stream
from verify425 import _operation


def _check(ok, message):
    if not ok:
        raise ValueError('426: ' + message)


def _method(op):
    return 'POST' if op in ('O', 'H', 'J') else 'GET'


def _direct(mode, union, prefix, op):
    """Scan all compatible training histories explicitly only for a true hole."""
    if None not in prefix:
        return mode.get((prefix, op), 63)
    mask = 0
    for (past, current), phases in union.items():
        if current == op and len(past) == len(prefix) and all(
                v is None or v == p for v, p in zip(prefix, past)):
            mask |= phases
    return mask or 63


class _Replay:
    def __init__(self, source, table):
        self.streams = [Stream(source, table) for _ in range(3)]
        self.full = self.partial = self.restored = ()
        self.gapped = False

    def predict(self, rank, op, skip, opening, actual, delayed, mode, union):
        original = mode.get((self.full, op), 63)
        if skip:
            return None, None, None, original, None, None, None
        previous_missing = bool(self.partial and self.partial[-1] is None)
        if previous_missing and actual is not None:
            self.restored = self.restored[:-1] + ((actual, None),)
        classic = []
        for stream, prior in zip(self.streams, (None, actual, delayed), strict=True):
            if previous_missing and prior is not None:
                stream.issue(rank-1, _method(prior), prior)
                stream.finish(None)
            mask = stream.issue(rank, _method(op), op)
            if not self.gapped and opening and not mask & 4:
                mask |= 5
            classic.append(mask)
        hole, repair, late = classic
        partial = _direct(mode, union, self.partial, op)
        restored = _direct(mode, union, self.restored, op)
        narrow = (hole.bit_count() > 1 and repair.bit_count() == 1 and repair & hole)
        return hole, repair, late, original, partial, restored, repair if narrow else hole

    def complete(self, op, code, skip):
        self.full = self.full[-2:] + ((op, code),)
        item = None if skip else (op, code)
        self.partial = self.partial[-2:] + (item,)
        self.restored = self.restored[-2:] + (item,)
        if skip:
            self.gapped = True
        else:
            for stream in self.streams:
                stream.finish(code)


def _validate(packet, cutoff, actual, delayed, expected):
    _check(type(packet) is tuple and len(packet) == 2, 'missing payload')
    detail = packet[1]
    _check(type(detail) is tuple and detail == (cutoff, actual, delayed, expected)
           and type(detail[0]) is int and type(detail[3]) is tuple
           and all(type(group) is tuple for group in detail[3])
           and all(m is None or type(m) is int and 1 <= m <= 63
                   for group in detail[3] for m in group), 'wrong receiver observation')


def verify(row, source, table, models):
    """Validate all 14 masks, ticket bindings and temporal eligibility per call."""
    mode, union = (models['3/'+k].table for k in ('mode', 'union'))
    seen, keys = set(), set()
    for jobs in row['jobs']:
        i = 0
        for job in jobs:
            key = job['key']
            _check(type(key) is tuple and len(key) == 2
                   and all(type(x) is int and x > 0 for x in key) and key not in keys,
                   'invalid job identity')
            keys.add(key)
            replay = [_Replay(source, table) for _ in range(2)]
            previous = None
            for rank, call in enumerate(job['calls']):
                ticket, route, sent, placed = call[:4]
                _check(ticket not in seen, 'ticket reuse')
                seen.add(ticket)
                server = row['envelopes'][ticket]
                reader, published, acquired = row['readings'][ticket]
                old, (cutoff, _, _, _) = server
                _check(type(old[0]) is bool, 'opening witness')
                observed_route, arrived, (_, ready), process = row['checked'][ticket]
                op = _operation(route)
                bound, index, service_op, pushed, received = row['registry'][ticket]
                _check(type(bound) is tuple and bound == key and all(type(x) is int for x in bound)
                       and type(index) is int and index == rank and route == observed_route
                       and service_op == op and route[1] == _method(op),
                       'incorrect service witness binding')
                _check(all(type(t) is int for t in (sent, cutoff, published, acquired, placed,
                                                    arrived, pushed, received, ready, process))
                       and sent <= cutoff <= published <= placed <= arrived <= pushed <= ready <= process
                       and pushed <= received and published <= acquired, 'clock order')
                actual = delayed = None
                if previous is not None:
                    prior, at = previous
                    if at < cutoff:
                        actual = prior
                    if at + 120_000_000 < cutoff:
                        delayed = prior
                skip = i % 16 == 9
                expected = tuple(s.predict(rank, op, skip, old[0], actual, delayed, mode, union)
                                 for s in replay)
                _validate(server, cutoff, actual, delayed, expected)
                _validate(reader, cutoff, actual, delayed, expected)
                _check(server == reader, 'receiver payload disagreement')
                # Only now is the current response available for later calls.
                replay[0].complete(op, call[5], skip)
                replay[1].complete(op, None if 19 <= i % 32 <= 22 else call[5], skip)
                previous = service_op, received
                i += 1
    _check(all(seen == row[field].keys()
               for field in ('registry', 'envelopes', 'readings', 'checked')), 'ticket sets')
    return len(seen)
