"""Label-free counts of strictly prior activity within each organization."""

from collections import Counter, defaultdict
from operator import itemgetter


def _natural(value):
    return type(value) is int and value >= 0


def prior_counts(records, lag, *, window=None):
    """Return (same signature, all) counts indexed by (org, case).

    Each input row is an (org, case, stamp, signature) tuple. The caller
    supplies immutable, hashable signature tuples without outcome labels.
    For stamp t the upper bound t - lag is exclusive. With a window, the
    lower bound t - lag - window is inclusive. Duplicate cases are invalid.

    Sorting costs O(n log n). Each row enters and leaves the active history
    at most once, using expected constant-time dictionary operations. Space
    is O(n). Counts describe the input history, not the phase of a task.
    """
    if not _natural(lag):
        raise ValueError("lag must be a nonnegative integer")
    if window is not None and (not _natural(window) or window == 0):
        raise ValueError("window must be a positive integer or None")
    try:
        rows = iter(records)
    except TypeError as exc:
        raise ValueError("records must be iterable") from exc

    groups = defaultdict(list)
    seen = set()
    for row in rows:
        if type(row) is not tuple or len(row) != 4:
            raise ValueError("expected an (org, case, stamp, signature) tuple")
        org, case, stamp, signature = row
        if not (_natural(org) and _natural(case) and _natural(stamp)):
            raise ValueError("org, case and stamp must be nonnegative integers")
        if type(signature) is not tuple:
            raise ValueError("signature must be a tuple")
        try:
            hash(signature)
        except TypeError as exc:
            raise ValueError("signature must be hashable") from exc
        key = (org, case)
        if key in seen:
            raise ValueError("duplicate (org, case)")
        seen.add(key)
        groups[org].append(row)

    result = {}
    for group in groups.values():
        group.sort(key=itemgetter(2))
        left = right = 0
        counts = Counter()
        for org, case, stamp, signature in group:
            cutoff = stamp - lag
            # The current row is at or above cutoff, so right cannot pass it.
            while group[right][2] < cutoff:
                counts[group[right][3]] += 1
                right += 1
            if window is not None:
                lower = cutoff - window
                while left < right and group[left][2] < lower:
                    counts[group[left][3]] -= 1
                    left += 1
            result[org, case] = (counts[signature], right - left)
    return result
