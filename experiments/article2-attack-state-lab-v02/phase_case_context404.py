"""First-alert triage conditional on other detectors active in this tenant.

The history is per organization. Do not mix tenants or feed incident verdicts.
This model emits case probabilities only. There is no task/phase attribution.
"""
from collections import Counter, deque
from math import fsum
from phase_case_profile import Alert, ProfileFit, METHODS, LABELS, MASS

FULL = METHODS.index("full")
DET = METHODS.index("detector")


def width(others):
    return min(len(others).bit_length(), 4)


class Earlier:
    """Supply one batch per distinct occupied second, including non-first alerts."""
    def __init__(self, *, lag=0, omit_period=0):
        if any(type(x) is not int or x < 0 for x in (lag, omit_period)):
            raise ValueError("invalid stress parameters")
        self.lag = lag
        self.period = omit_period
        self.last = None
        self.counter = 0
        self.future = deque()
        self.window = deque()
        self.counts = Counter()

    def before(self, second, detectors):
        if type(second) is not int or self.last is not None and second <= self.last:
            raise ValueError("combine one second before observing")
        values = frozenset(detectors)
        if not values or any(type(d) is not str or not d.strip() for d in values):
            raise ValueError("missing detector")
        self.last = second
        while self.future and self.future[0][0] < second:
            _, incoming = self.future.popleft()
            if len(self.window) == 32:
                for value in self.window.popleft():
                    self.counts[value] -= 1
                    if not self.counts[value]:
                        del self.counts[value]
            self.window.append(incoming)
            self.counts.update(incoming)
        if not self.period or self.counter % self.period:
            self.future.append((second+self.lag, values))
        self.counter += 1
        return tuple(sorted(self.counts))


def other_detectors(prior, current):
    return tuple(d for d in prior if d != current)


def _check(alert, context):
    if (not isinstance(alert, Alert) or alert.keys()[3] is None or
            type(context) is not tuple or
            any(type(x) is not str or not x.strip() for x in context) or
            context != tuple(sorted(set(context))) or alert.detector in context):
        raise ValueError("invalid context")


def _blend(counts, backoff):
    if counts is None:
        return backoff
    mass = MASS + fsum(counts)
    return tuple((v + MASS*p) / mass for v, p in zip(counts, backoff, strict=True))


class ContextFit:
    def __init__(self):
        self.base = ProfileFit()
        self.widths = {}
        self.sources = {}

    def add(self, batch, grade):
        """One unit per case, shared among calls then among other detectors."""
        batch = tuple(batch)
        label = LABELS.index(grade)
        for alert, context in batch:
            _check(alert, context)
        self.base.add([a for a, _ in batch], grade)
        weight = 1.0 / len(batch)
        for alert, context in batch:
            key = (alert.keys()[3], width(context))
            self.widths.setdefault(key, [0.0]*3)[label] += weight
            for other in context:
                self.sources.setdefault((key, other), [0.0]*3)[label] += weight/len(context)

    def freeze(self):
        return ContextTriage(self.base.freeze(), {k:tuple(v) for k,v in self.widths.items()},
                             {k:tuple(v) for k,v in self.sources.items()})


class ContextTriage:
    def __init__(self, base, widths, sources):
        self.base = base
        self.widths = widths
        self.sources = sources

    def predict(self, alert, context):
        _check(alert, context)
        forecasts = self.base.predict_alert(alert)
        prob = forecasts[FULL]
        key = (alert.keys()[3], width(context))
        breadth = _blend(self.widths.get(key), prob)
        if context:
            preds = [_blend(self.sources.get((key, d)), breadth) for d in context]
            result = tuple(fsum(x)/len(context) for x in zip(*preds, strict=True))
        else:
            result = breadth
        return forecasts[DET], prob, breadth, result
