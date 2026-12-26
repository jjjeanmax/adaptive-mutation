"""Passive use at the executor when the grant owner may have restarted.

One serialized executor retains a single ticket for each in-flight computation.
An attempt is a fresh local object owned by the executor, never deserialized
from the owner's checkpoint. Lose the executor or the ticket, lose the estimate.
No claim of protection against a dishonest local executor or a rollback of both
sources. A positive result only preserves the producer's set of phases.
"""
from phase_request_history import ALL
from phase_request_owner_revision import Grant, Selection, select


class PendingUse:
    """Mint once on receipt, never reconstruct a ticket from a delayed reply."""

    __slots__ = ('_ticket',)

    def __init__(self, attempt, initial, opened, receipt):
        self._ticket = None
        if type(attempt) is object and type(initial) is Grant:
            self._ticket = attempt, initial, opened, receipt

    def take(self, current, running_attempt, sampled, *, trusted=False):
        """Call inside the executor's serialized use step, before releasing it.

        current is the authenticated grant read back from the owner.
        running_attempt is the live local identity for this exact work, or
        None on completion or missing evidence. Consume even on failure.
        """
        ticket, self._ticket = self._ticket, None
        if not ticket:
            return Selection(False, ALL, 'no_ticket')
        attempt, initial, opened, receipt = ticket
        result = select(initial.work, opened, receipt, initial, current,
                        sampled, trusted=trusted)
        if not result.current:
            return result
        if running_attempt is None:
            return Selection(False, ALL, 'no_live_attempt')
        if running_attempt is not attempt:
            return Selection(False, ALL, 'other_attempt')
        return result
