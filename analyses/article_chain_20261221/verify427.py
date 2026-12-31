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
        raise ValueError('427: ' + message)


def _method(op):
    return 'POST' if op in ('O', 'H', 'J') else 'GET'


from verify426 import _validate
from burst426c import brute


class _Replay:
    def __init__(self,source,table,gate):
        self.stream=Stream(source,table)
        self.histories=[(),(),()]
        self.gapped=False
        self.gate=gate.keys

    def predict(self,rank,op,skip,opening,actual,delayed,mode,union):
        if skip:
            return (None,)*5
        if self.histories[0] and self.histories[0][-1] is None:
            for i,prior in enumerate((actual,delayed),1):
                if prior is not None:
                    self.histories[i]=(*self.histories[i][:-1],(prior,None))
        m=self.stream.issue(rank,_method(op),op)
        if not self.gapped and opening and not m&4:
            m|=5
        def get(h):
            return (brute(union,h,op) if any(x is None or x[1] is None for x in h)
                    else mode.get((h,op),63))
        before,typed,late=map(get,self.histories)
        def narrow(value):
            return value if (before,value,op) in self.gate else before
        return m,before,typed,narrow(typed),narrow(late)

    def complete(self,op,code,skip):
        item=None if skip else (op,code)
        self.histories=[(*h[-2:],item) for h in self.histories]
        if skip:
            self.gapped=True
        else:
            self.stream.finish(code)


def verify(row, source, table, models,gate):
    """Validate all 10 masks, ticket bindings and temporal eligibility per call."""
    mode, union = models['3/mode'].table, models['3/union']
    seen, keys = set(), set()
    for jobs in row['jobs']:
        i = 0
        for job in jobs:
            key = job['key']
            _check(type(key) is tuple and len(key) == 2
                   and all(type(x) is int and x > 0 for x in key) and key not in keys,
                   'invalid job identity')
            keys.add(key)
            replay = [_Replay(source, table,gate) for _ in range(2)]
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
