"""Passive two-stage history correction, one authenticated task version per stream.

An early membership reply may refine the current estimate. A receiver repeat
reply and a proposed service object arrive only AFTER all estimates. They can
change only the next state. No labels, role, goal or end results are features.
The caller authenticates sources and supplies complete in-order batches.
"""
from typing import NamedTuple

from phase_request_history import ALL, Query, key
from phase_request_object_choice import Answer, Choice, Question, number, select, valid
from phase_request_reconciled_hint import Hint, Intake, Stream as Reconciled, identity
from phase_request_resilient import recent
from phase_request_restored import Stream as Base


class RepeatQuestion(Question):
    """Distinct receiver message, even if its members match the early query."""
    __slots__ = ()


class Report(NamedTuple):
    scope: tuple
    tick: int
    hint: Hint
    resource: int
    received: int


class Update(NamedTuple):
    resource: int | None
    status: str


def infer(proposed, facts):
    """Intersect exact membership constraints over an unbounded identifier space."""
    if proposed is not None and not number(proposed):
        raise ValueError('bad object')
    if type(facts) is not tuple or any(
            type(s) is not frozenset or not all(map(number, s)) or type(b) is not bool
            for s, b in facts):
        raise ValueError('bad constraint')
    if proposed is not None and all((proposed in s) == b for s, b in facts):
        return Update(proposed, 'consistent')
    positive = [s for s, b in facts if b]
    if positive:
        domain = positive[0].intersection(*positive[1:])
        domain = domain.difference(*(s for s, b in facts if not b))
        if len(domain) == 1:
            return Update(next(iter(domain)), 'unique')
    return Update(None, 'gap')


def evidence(q, reply, start, stop, margin):
    """An absent, foreign or late reply cannot justify a constraint."""
    if q is None or type(reply) is not Answer or type(reply.included) is not bool:
        return None
    got = reply.question
    if (type(got) is not type(q) or not valid(got.scope, got.tick, got.hint)
            or type(got.members) is not frozenset or not all(map(number, got.members))
            or got != q or not number(reply.received)
            or not start + margin < reply.received < stop - margin):
        return None
    return q.members, reply.included


class Stream(Reconciled):
    """Request estimates and closure updates never share mutable output.

    begin -> issue -> close. Keys in replies and reports are request IDs.
    Errors in the source linkage retire the affected version. Missing object
    evidence alone leaves a gap. Upstream must reject duplicate dictionary keys.
    """

    def __init__(self, scope, *models, uncertainty=0):
        if (type(scope) is not tuple or len(scope) != 3 or not all(map(key, scope[:2]))
                or not number(scope[2]) or scope[2] == 0 or not number(uncertainty)):
            raise ValueError('scope or clock error')
        super().__init__(*models)
        self.scope = scope
        self.margin = 2 * uncertainty
        self.last_close = -1
        self._reset()

    def _reset(self):
        self._choices = {}
        self._answers = {}
        self._cutoff = None
        self._repeat = {}

    def stop(self):
        self._reset()
        return super().stop()

    def begin(self, tick, calls, *, complete):
        """Return one choice per input. The final masks are issued by issue()."""
        n = len(calls) if type(calls) is tuple and calls else 1
        if (not number(tick) or tick <= self.last_close or type(calls) is not tuple
                or not calls or self.recovered):
            self.stop()
            return (Choice(),) * n
        raw = super().begin(tick, calls, complete=complete)
        if not self.valid:
            return (Choice(),) * n
        result = []
        for field, (_, _, fallback) in zip(self.batch[1], raw, strict=True):
            rid, name = identity(field)
            choice = Choice(fallback)
            if type(field) is Hint:
                choice = select(self.observer.tables.get(name), self.confirmed,
                                self.scope, tick, field)
                if choice.fallback != fallback:
                    self.stop()
                    return (Choice(),) * n
            self._choices[rid] = choice
            result.append(choice)
        return tuple(result)

    def issue(self, cutoff, replies):
        """Freeze every mask before permitting any receiver or service updates."""
        if (not self.valid or not self.batch or self._cutoff is not None
                or not number(cutoff) or cutoff <= self.batch[0]
                or type(replies) is not dict or not replies.keys() <= self._choices.keys()):
            n = len(self._choices) or 1
            self.stop()
            return (ALL,) * n
        self._cutoff = cutoff
        masks = []
        for rid, choice in self._choices.items():
            fact = evidence(choice.question, replies.get(rid), self.batch[0], cutoff, self.margin)
            if fact is None:
                masks.append(choice.fallback)
            else:
                masks.append(choice.yes if fact[1] else choice.no)
                self._answers[rid] = fact
        return tuple(masks)

    def questions(self):
        """Question for a separate receiver about the actual pre-existing history."""
        if self._cutoff is None:
            raise ValueError('no issue')
        tick, calls = self.batch
        for field in calls:
            if type(field) is Hint:
                members = recent(self.windows.get(field.before, ()), field.service)
                if members:
                    self._repeat[field.request] = RepeatQuestion(self.scope, tick, field, members)
        return dict(self._repeat)

    def finish(self, links):
        raise ValueError('use close with explicit delivery times')

    def close(self, links, at, reports, replies, *, verify_early=True):
        """Return updates for hidden objects only. None indicates a linkage failure."""
        if (type(verify_early) is not bool or not self.valid or self._cutoff is None
                or not number(at) or at <= self._cutoff
                or type(reports) is not dict or type(replies) is not dict or self.recovered
                or not replies.keys() <= self._repeat.keys()):
            self.stop()
            return None
        tick, calls = self.batch
        names, exact, updates = [], [], {}
        for field in calls:
            rid, name = identity(field)
            names.append((rid, name))
            if type(field) is Hint:
                item = reports.get(rid)
                proposed = None
                if rid in reports:
                    if (type(item) is not Report or not valid(item.scope, item.tick, item.hint)
                            or (item.scope, item.tick, item.hint) != (self.scope, tick, field)
                            or not number(item.resource) or not number(item.received)):
                        self.stop()
                        return None
                    if self._cutoff + self.margin < item.received < at - self.margin:
                        proposed = item.resource
                late = evidence(self._repeat.get(rid), replies.get(rid),
                                self._cutoff, at, self.margin)
                early = self._answers.get(rid) if verify_early else None
                facts = tuple(x for x in (early, late) if x is not None)
                update = infer(proposed, facts)
                updates[rid] = update
                if update.resource is None:
                    # No reconstructed object can support an exact history veto.
                    exact.append(ALL)
                    continue
                field = Intake(Query(rid, name, update.resource, field.method), field.service)
                self.recovered[rid] = field
            exact.append(Base.project(self, tick, field, name))
        if not reports.keys() <= updates.keys() or not Base.finish(self, links):
            self.stop()
            return None
        try:
            self.confirmed.begin(tuple(names), bytes(exact))
        except ValueError:
            self.stop()
            return None
        if not self.confirmed.close(links, verified=True):
            self.stop()
            return None
        self.cases.clear()
        self.observed_bits.clear()
        self._reset()
        self.last_close = at
        return updates
