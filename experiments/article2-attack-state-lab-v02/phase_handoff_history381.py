"""Passive context continuity over variable-length handoffs, one service.

Check prior history first. Other sites only corroborate deviations.
This evidence may not distinguish an outage from an unauthorized action.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_context_history381 import reduce_snapshot, UNKNOWN, NEW, SAME


class ChainResult(NamedTuple):
    any_change: str
    majority: str
    two_sites: str


def windows(path, length):
    if not path:
        return frozenset()
    return frozenset(path[j:j+length] for j in range(len(path)-length+1))


class HandoffHistory:
    automatic_defender_action_authorized = False

    def __init__(self, past, length):
        if type(length) is not int or length not in (2,3):
            raise ValueError("use two or three consecutive nodes")
        self._width = length
        self._through = -1
        self._seen = set()
        for stamp,rows in past:
            if type(stamp) is not int or stamp <= self._through:
                raise ValueError("expected strictly increasing snapshot times")
            self._through = stamp
            for path in reduce_snapshot(rows).values():
                self._seen.update(windows(path,length))

    def evaluate(self, stamp, items, site, *, omitted=frozenset()):
        """Only for a closed historical observation. Omission is for ablation."""
        if type(stamp) is not int or stamp<=self._through:
            raise ValueError("history must precede observation")
        if type(omitted) is not frozenset or any(
                type(w) is not tuple or len(w)!=self._width for w in omitted):
            raise ValueError("invalid set of withheld windows")
        total = Counter()
        changes, origins = {}, {}
        ballots = defaultdict(Counter)
        history = self._seen.difference(omitted)
        for k,path in reduce_snapshot(items).items():
            group = site[k]
            if type(group) is not str or not group.strip():
                raise ValueError("unscoped site")
            total[group] += 1
            origins[k] = group
            links = windows(path,self._width) - omitted
            if history and links:
                changes[k] = links - history
                ballots[group].update(changes[k])
            else:
                changes[k] = None
        votes = Counter()
        for group,counts in ballots.items():
            votes.update(link for link, n in counts.items() if 2*n > total[group])
        results = {}
        for k,links in changes.items():
            if not links:
                results[k] = ChainResult(*((UNKNOWN if links is None else SAME),)*3)
                continue
            g = origins[k]
            support = max(votes[v] - (2*ballots[g][v]>total[g]) for v in links)
            majority = support>=2 and 2*support>len(total)-1
            results[k] = ChainResult(NEW, NEW if majority else UNKNOWN,
                                     NEW if support>=2 else UNKNOWN)
        return results
