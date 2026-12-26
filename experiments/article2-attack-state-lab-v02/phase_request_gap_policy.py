"""Preserve an existing partial decision. Fill only a completely open mask.

This statistical candidate runs on the same passive inputs as the six
range outputs. It never uses an evaluation label, a result or a future link.
"""
from phase_request_history import ALL
from phase_request_ranges import Observer as Ranges


def fill(repeat, active):
    if repeat == ALL and active > 1 and active.bit_count() == 1 and active & ALL:
        return active
    return repeat


class Observer(Ranges):
    def begin(self, tick, calls, *, complete):
        rows = super().begin(tick, calls, complete=complete)
        return tuple((*row, fill(row[2], row[4])) for row in rows)
