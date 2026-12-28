"""Passive response loss in one ordered trajectory. Only TRAIN uses four views."""
from collections import Counter

from phase_order_directions import Directions, Table, profiles
from phase_order_origin import Prefix


VIEWS = ("full", "drop_all", "drop_odd", "drop_even")


def histories(instruction, resources, recipients, steps, *, training):
    """Return all views of a request before reading its response.

    Steps contain only tool, args, obs. An explicit None differs from a
    successfully received empty string. Number replies from one.
    """
    readers = [(Prefix(instruction, resources, recipients), Directions(instruction))
               for _ in (VIEWS if training else VIEWS[:3])]
    for pos, step in enumerate(steps, 1):
        yield tuple((origin.request(pos, step["args"]), cue.begin(pos, step["tool"]))
                    for origin, cue in readers)
        received = step["obs"]
        replies = (received, None, None if pos % 2 else received,
                   received if pos % 2 else None)
        for (origin, cue), reply in zip(readers, replies[:len(readers)], strict=True):
            origin.close(pos, reply)
            cue.close(pos, reply)


def mixed_keys(row, origin, cue):
    # Keep the eight original fallback levels from 252. In 260 the first
    # added level pooled an absent previous reply with the very first step.
    for level, key in enumerate(profiles(row, origin, cue, link=True)):
        if level >= 8:
            if cue.last is not None:
                status = 2
            elif cue.incomplete:
                status = 1
            else:
                status = 0
            key = status, key
        yield level, key


class Mixed:
    """Equal mass per TRAIN step. Each view is one quarter of an observation."""

    def __init__(self):
        self.counts = Counter()
        self.frozen = False

    def add(self, row, views, positive):
        if self.frozen or type(positive) is not bool or len(views) != len(VIEWS):
            raise ValueError("invalid training group")
        # Validate all four views before incrementing any cell.
        keys = [key for origin, cue in views for key in mixed_keys(row, origin, cue)]
        for key in keys:
            self.counts[key, positive] += 1

    def freeze(self):
        if not self.counts:
            raise ValueError("missing training data")
        self.frozen = True

    def infer(self, row, origin, cue):
        if not self.frozen:
            raise ValueError("training is open")
        a, b = 1, 2
        for key in mixed_keys(row, origin, cue):
            positive = self.counts[key, True]
            n = positive + self.counts[key, False]
            if n:
                weight = (2 if key[0] == 0 else 8) * len(VIEWS)
                a, b = positive*b + weight*a, (n + weight)*b
        return a, b, True if 20*a >= 19*b else False if 20*a <= b else None


def abstain(prediction, cue):
    """The score remains the control's score. Only the decision is widened."""
    a, b, decision = prediction
    return a, b, None if cue.incomplete else decision


class Models:
    def __init__(self):
        self.all_missing = Table(link=True)
        self.odd_missing = Table(link=True)
        self.mixed = Mixed()

    def add(self, row, views, positive):
        self.mixed.add(row, views, positive)
        self.all_missing.add(row, *views[1], positive)
        self.odd_missing.add(row, *views[2], positive)

    def freeze(self):
        self.mixed.freeze()
        self.all_missing.freeze()
        self.odd_missing.freeze()

    def infer(self, row, views, controls):
        full, lost, odd = views
        known = (controls[0], self.all_missing.infer(row, *lost),
                 self.odd_missing.infer(row, *odd))
        combined = tuple(self.mixed.infer(row, *view) for view in (full, lost, odd))
        widened = tuple(abstain(value, cue)
                        for value, (_, cue) in zip(controls, views, strict=True))
        return tuple(controls) + known + combined + widened
