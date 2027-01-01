"""Predict the additional independent approvals created by a single copy.

The register is complete for the batch. Each work item has one previous
signatory. Eligibility and a second independent signatory are both necessary.
None means missing evidence. The empty tuple means no new approval.
"""


def conclude(existing, offer, receipt, *, links=False, single=False):
    if not existing or offer is None or (not single and receipt is None):
        return None
    try:
        first = dict(existing)
        planned = dict(offer)
        if (len(first) != len(existing) or len(planned) != len(offer)
                or not planned.keys() <= first.keys()):
            return None
        if not single and (len(receipt) != len(planned) or dict(receipt) != planned):
            return None
        return tuple(sorted(k for k, person in planned.items() if links or first[k] != person))
    except (TypeError, ValueError):
        return None
