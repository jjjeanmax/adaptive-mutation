"""Read anonymised requests once, returning a decision only for a valid group.

The input comes from one trusted serial dispatcher. A failed transfer ends
this stream. Post-completion links use the unchanged AtService protocol.
"""
from re import compile
from phase_request_at_service import AtService, require, MAX, FIELD
from phase_request_series import Intake, Query

_hex = compile(b'[0-9a-f]{32}').fullmatch


def _unpack(payload, observer=None, tick=None):
    require(type(payload) is bytes and 0 < len(payload) <= 4096 * FIELD.size
            and not len(payload) % FIELD.size)
    calls = []
    if observer is not None:
        require(observer.valid and observer.pending is None and type(tick) is int
                and observer.last < tick
                and len(observer.seen) + len(payload) // FIELD.size <= 65536)
        requests, counts, answers = set(), {}, []
    for a, b, host, obj, method in FIELD.iter_unpack(payload):
        require(method < 2 and _hex(a) and _hex(b))
        req, key = a.decode('ascii'), b.decode('ascii')
        item = Intake(Query(req, key, obj, ('GET', 'POST')[method]), host)
        calls.append(item)
        if observer is not None:
            count = counts.get(key, 0)
            require(count < 2 and key not in observer.closed and
                    req not in observer.seen and req not in requests)
            counts[key] = count + 1
            requests.add(req)
            # Pure lookup against the last committed group. No partial
            # answers are released, even when only the last field is bad.
            answers.append(observer._estimate(item))
    if observer is None:
        return tuple(calls)
    observer.pending = tuple(calls)
    observer.seen.update(requests)
    observer.last = tick
    return tuple(answers)


def decode(payload):
    return _unpack(payload)


class Joined(AtService):
    def read(self, gen, tick, payload):
        available, self.valid = self.valid, False
        require(available and not self.open and type(gen) is int and self.last < gen <= MAX)
        result = _unpack(payload, self.receiver, tick)
        self.last, self.open, self.valid = gen, True, True
        return result
