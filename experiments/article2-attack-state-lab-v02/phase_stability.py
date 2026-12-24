"""Passive per-task decision rule for the 50 ms stream. No feedback from labels."""
from phase_cadence import RollingStream
from state_estimator import StateDecision


class PhaseSupport:
    """An uncertain estimate cannot renew support for itself."""
    def __init__(self):
        self.support = {}

    def close(self, scope):
        self.support.pop(scope, None)

    def update(self, scope, tick, fresh, decision):
        # The monotone 50 ms index is checked by RollingStream before scoring.
        previous = self.support.pop(scope, None)
        if decision.reason == 'supported':
            if fresh:
                self.support[scope] = (tick, decision.possible[0])
            return decision
        if previous is None or decision.reason != 'uncertain':
            return decision
        start, q = previous
        if 0 < tick-start < 4 and decision.probabilities[q] > .5:
            self.support[scope] = previous
            return StateDecision(decision.probabilities, (q,), 'recent_majority')
        return decision


class StableEstimator:
    """Produce a decision at every cut, with the original calibrated vector."""
    def __init__(self, model, base):
        self.stream = RollingStream(base)
        self.model = model
        self.rule = PhaseSupport()

    def estimate(self, scope, end, events, sources):
        batch = list(events)
        features, status = self.stream.cut(scope, end, batch, sources)
        try:
            raw = self.model.score(features, status)
            return self.rule.update(scope, round(end*20), bool(batch), raw)
        except Exception:
            self.rule.close(scope)
            raise

    def close(self, scope):
        self.stream.close(scope)
        self.rule.close(scope)
