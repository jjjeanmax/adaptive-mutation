"""Passive two-line inference with incomplete training histories.

Only a contiguous suffix can support a context count. This stream requires
complete, ordered request kinds and a line per return. Client roles, codes,
current binding and dates are not inputs. Drop the cursor on any error.
"""
from collections import Counter
from functools import lru_cache

from phase_prefix442d import Prefix
from phase_prepared440 import OPS
from phase_request_graph402 import ALL, _check_op

RULES = ("reference", "forecast", "suffix", "backoff", "guard", "union")


def top(counts):
    if not counts:
        return ALL
    high = max(counts.values())
    return sum(1 << q for q, n in counts.items() if n == high)


class Context:
    def __init__(self):
        self.counts = {}

    def add(self, history, op, phase):
        _check_op(op)
        if (type(history) is not tuple or len(history) > 3 or
                type(phase) is not int or phase not in range(6)):
            raise ValueError("invalid training example")
        for prior in history:
            if prior is not None:
                _check_op(prior)
        # Empty context means real start, never a partial history.
        for start in range(max(len(history), 1)):
            suffix = history[start:]
            if None in suffix:
                continue
            for kind in (op, None):
                self.counts.setdefault((suffix, kind), Counter())[phase] += 1

    def freeze(self, reference):
        table = {k: top(v) for k, v in self.counts.items()}

        def longest(h, kind):
            for i in range(max(1, len(h))):
                value = table.get((h[i:], kind))
                if value is not None:
                    return value
            return ALL

        @lru_cache(maxsize=16384)
        def answer(history, op):
            past = tuple((k, None) for (k, _), _ in history)
            h = tuple(k for k, _ in past)
            retired = bool(history and history[-1][0][1])
            base = reference.answer(past, op, retired)
            forecast = longest(h, None)
            suffix = longest(h, op)
            primary = base if (h, op) in table or retired and reference.eligible(past) else forecast
            conflict = base != primary and base.bit_count() == primary.bit_count() == 1
            guard = base | primary if conflict else primary
            return base, forecast, suffix, primary, guard, base | forecast

        return answer


class Stream:
    def __init__(self, reference, answer, rules=RULES):
        self.rules = rules
        self.cursor = Prefix(reference)
        self.answer = answer

    def issue(self, op):
        _check_op(op)
        expected = self.cursor.issue(op)
        out = [[0, 0] for _ in self.rules]
        for state in self.cursor.stream.states:
            for j in (0, 1):
                if state[j+2] is None:
                    for mask, pair in zip(self.answer(state[j], op), out, strict=True):
                        pair[j] |= mask
        if tuple(out[0]) != expected:
            raise RuntimeError("baseline changed")
        return tuple(map(tuple, out))

    def observe(self, compatible):
        self.cursor.registered(compatible)

    def returned(self, line):
        self.cursor.returned(line)

    def check_end(self):
        self.cursor.check_end()
