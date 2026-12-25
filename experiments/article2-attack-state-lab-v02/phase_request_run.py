"""Passive request inference using the completed read run preceding a change.

Same query and completion contract as phase_request_history. Keep the table
for ordinary requests unchanged. Never use a current completion, a role, a
scenario key, or a time interval to decide a phase.
"""
from phase_request_history import Histories, MIN_SUPPORT, decide, predict


def prior_reads(rows, query):
    """A bounded extra stratum for the first four non-read calls after reads."""
    if query.method != 'POST':
        return None
    tail = 0
    reads = 0
    failed = False
    distinct = set()
    for symbol, resource in reversed(rows):
        if symbol >= 2:
            if reads:
                break
            tail += 1
            if tail >= 4:
                return None
        else:
            reads += 1
            distinct.add(resource)
            failed |= symbol == 1
            if reads == 12:
                break
    if reads < 6:
        return None
    return (reads == 12, failed, len(distinct) >= 9)


class RunHistory(Histories):
    """Session rotation and invalidation are inherited from the base collector."""
    def snapshot(self, tick, q):
        base = super().snapshot(tick, q)
        if base is None:
            return None
        return base, prior_reads(self.log.get(self._index(q.before), ()), q)


def estimate(model, extra, vector):
    if vector is None:
        return predict(*model, None)
    base, prior = vector
    counts = extra.get(prior) if prior is not None else None
    if counts is not None and sum(counts) >= MIN_SUPPORT:
        return decide(counts, model[1])
    return predict(*model, base)
