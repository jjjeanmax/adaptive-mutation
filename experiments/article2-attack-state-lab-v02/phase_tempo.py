"""Causal completion timing for a passive, two-source defensive monitor."""
from math import isfinite
from statistics import median

from phase_dual import (STEP, FIRST, LAST, MS, DELAY, KEEP, UNKNOWN, SERVER_WIDTH,
                        category, service, encode, require, GapModel)
from phase_return_snapshot import validate_part

WINDOW = 2_000 * MS
LIMIT = 32
NAMES = ('tempo', 'clock_only', 'standalone')


def extend(previous, part, durations, boundary):
    """Update a single watermark. Missed snapshots cannot prove silence."""
    if part is None:
        require(durations is None)
        return previous
    old, widths, events = previous
    new = validate_part(part, boundary, old)
    require(new is not None and type(durations) is list and
            len(durations) == len(new[1]) and
            all(type(d) is int and 0 <= d <= 20 for d in durations))
    diff = new[0] - (old[0] if old else 0)
    overlap = max(0, len(durations) - diff)
    require(not overlap or widths[-overlap:] == durations[:overlap])
    if diff > len(durations):
        events = []  # unknown gap, no interpolation across it
    added = [(t, category(s), d) for (t, s), d in
             zip(new[1][overlap:], durations[overlap:], strict=True)]
    kept = [e for e in events + added if e[0] >= boundary - WINDOW]
    return new, durations.copy(), kept[-LIMIT:]


def describe(part, bound):
    record, _, history = part
    # The age is relative to the last received watermark, not the current tick.
    lag = bound - record[2] if record else WINDOW
    events = [e for e in history if e[0] >= bound - WINDOW] if lag <= 200*MS else []
    gaps = [(b[0]-a[0])//MS for a, b in zip(events, events[1:])]
    pauses = [g for g in gaps if g >= 25][-6:]
    sizes = [1] if events else []
    for gap in gaps:
        if gap >= 25:
            sizes.append(1)
        else:
            sizes[-1] += 1
    age = (record[2]-events[-1][0])//MS if events else -1
    typical = int(median(pauses)) if pauses else -1
    relative = min(60, 10*age//typical) if typical > 0 else -1
    recent = events[-8:][::-1]
    widths = [v for _, _, v in recent]
    prefix = [min(5, lag//STEP), age, typical, relative, len(pauses),
              sum(g < 25 for g in gaps[-7:]), sum(s != 0 for _, s, _ in recent)]
    prefix += (sizes[::-1]+[-1]*4)[:4]
    for j in range(8):
        if j >= len(recent):
            prefix.extend((-1, -1))
        else:
            prefix.extend((recent[j][1], gaps[-1-j] if j < len(gaps) else -1))
    extra = (widths + [-1]*8)[:8] + [int(median(widths)) if widths else -1]
    return prefix, extra


EMPTY = (None, [], [])
BASE = SERVER_WIDTH + 2 * len(describe(EMPTY, 0)[0])
WIDTH = BASE + 2 * len(describe(EMPTY, 0)[1])


class Tempo:
    """One instance per trace. A damaged history is invalid until a new trace."""
    def __init__(self):
        self.tick = FIRST - 1
        self.rows = []
        self.parts = [EMPTY, EMPTY]
        self.valid = True

    def cut(self, tick, batch, frame, widths, available):
        require(type(tick) is int and self.tick + 1 == tick <= LAST
                and type(available) is bool)
        t = tick * STEP
        bound = t - DELAY
        last = 0 if tick == FIRST else self.tick / 20
        self.tick = tick
        rows = [e for e in self.rows if e[0] >= t - KEEP]
        for event in batch:
            time, arrival = event['occurred_s'], event['received_s']
            require(all(type(v) in (float, int) and isfinite(v) for v in (time, arrival))
                    and 0 <= time <= arrival and last <= arrival < tick/20)
            last = arrival
            at = round(time * 1e9)
            if at >= t - KEEP:
                rows.append((at, encode(event)))
        self.rows = sorted(rows)
        if self.valid:
            try:
                if frame is None:
                    require(widths is None)
                else:
                    require(type(frame) is dict and set(frame) == {'until', 'parts'}
                            and type(frame['until']) is int and frame['until'] == bound
                            and type(frame['parts']) is list and type(widths) is list
                            and len(frame['parts']) == len(widths) == 2)
                    self.parts = [extend(p, v, d, bound) for p, v, d in
                                  zip(self.parts, frame['parts'], widths, strict=True)]
            except ValueError:
                self.valid = False
        if not (self.valid and available and self.rows and self.rows[-1][0] >= t-200*MS):
            return None
        a, b = sorted(describe(part, bound) for part in self.parts)
        return service(self.rows, t) + a[0] + b[0] + a[1] + b[1]


def choose(p, fallback):
    if not p:
        return UNKNOWN
    k = max(range(6), key=p.__getitem__)
    if p[k] >= (.95 if k == 0 and fallback != 0 else .8):
        return k
    return fallback if fallback != UNKNOWN and p[fallback] >= .1 else UNKNOWN


class Estimator:
    def __init__(self, models):
        self.heads = [GapModel(models[k]) for k in ('full', 'clock')]
        require([h.columns for h in self.heads] == [WIDTH, BASE])

    def step(self, stream, tick, batch, frame, widths, available, prior):
        require(type(prior) is int and prior in range(7))
        x = stream.cut(tick, batch, frame, widths, available)
        if x is None:
            return [UNKNOWN] * 3, ()
        a, b = [h.score(x[:h.columns], 'observed').probabilities for h in self.heads]
        k = max(range(6), key=a.__getitem__)
        return [choose(a, prior), choose(b, prior), k if a[k] >= .8 else UNKNOWN], a
