"""Passive per-task phase observer with a one-way early evidence channel.

A scoped answer can influence only the estimate for the open request.
A late object is never an input to close(). Missing or suspect early
evidence yields the entire union, including on an unavailable receiver.
No phase, intent, or future outcome is supplied by the caller.
"""
from phase_request_repair import Stream, evidence


class Isolated:
    """One serialized owner per authenticated (session, task, version).

    Use begin, issue, close in that order. The outer coordinator validates
    assignments and provenance, and delivers issue's immutable masks before
    calling close. A broken lineage or invalid clock retires this instance.
    """

    def __init__(self, scope, *models, uncertainty=0):
        self._state = Stream(scope, *models, uncertainty=uncertainty)
        self._open = ()

    @property
    def valid(self):
        return self._state.valid

    def begin(self, tick, fields, *, complete):
        choices = self._state.begin(tick, fields, complete=complete)
        self._open = choices
        return choices

    def issue(self, cutoff, replies, *, trusted=False):
        choices, self._open = self._open, ()
        # Neither the reply nor a derived bit enters the history owner.
        masks = self._state.issue(cutoff, {})
        if not self.valid or trusted is not True or type(replies) is not dict:
            return masks
        questions = {c.question.hint.request for c in choices if c.question}
        if not replies.keys() <= questions:
            return masks
        out = list(masks)
        for pos, choice in enumerate(choices):
            q = choice.question
            if q is None:
                continue
            fact = evidence(q, replies.get(q.hint.request), q.tick, cutoff, self._state.margin)
            if fact is not None:
                out[pos] = choice.yes if fact[1] else choice.no
        return tuple(out)

    def close(self, links, at):
        # Stage only visible requests and local gaps.
        self._open = ()
        return self._state.close(links, at, {}, {}) is not None
