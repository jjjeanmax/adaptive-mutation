"""Online, conservative projection for delayed or incomplete review data.

The continuity certificate comes from the source, never the latest event.
A prefix can be enough to explain a dispatch but not to sustain authority.
"""
from typing import NamedTuple

from phase_review_purpose import Edition, Record, Purpose, infer, time_ok, _scope


class Prefix(NamedTuple):
    edition: Edition
    through: int     # inclusive completeness in the log's integer seconds
    received: int    # certificate received before this decision
    count: int       # independently reported number of records in this prefix


def confirmed(edition, trigger, at, records, prefix, *, require_vote=False):
    """Report only decisions stable on every extension of the sealed prefix.

    The source attests the edition, cutoff and total. A count mismatch
    detects pure loss, not an equal-count substitution or a false attestation.
    A missing or defective certificate never yields a singleton.
    """
    if not (_scope(edition) and type(prefix) is Prefix and _scope(prefix.edition)
            and prefix.edition==edition and type(records) is tuple
            and type(require_vote) is bool
            and all(time_ok(t) for t in (trigger,at,prefix.through,prefix.received,prefix.count))
            and trigger<=prefix.through<=prefix.received<at):
        return Purpose()
    visible = []
    for r in records:
        if type(r) is not Record or not time_ok(r.received):
            return Purpose()
        if r.received>=at:
            continue
        if not time_ok(r.event):
            return Purpose()
        if r.event<=prefix.through:
            if r.received>prefix.received:
                return Purpose()
            visible.append(r)
    if len(visible)!=prefix.count:
        return Purpose()
    purpose = infer(edition,trigger,at,tuple(visible),complete=True)
    # A fallback from state alone may explain a prior dispatch, but cannot
    # preserve a mask that depends on a specific approval event.
    if purpose.continuing is True and purpose.direct!='gate':
        purpose = purpose._replace(continuing=None)
    if require_vote and purpose.direct is None and not any(
            r.kind in ('approve','withdraw','block') and r.event<=trigger for r in visible):
        purpose = purpose._replace(combined=None,continuing=None)
    if prefix.through<at-1:
        # Even a correct historical decision cannot certify the present.
        purpose = purpose._replace(approved=None,continuing=None)
    return purpose
