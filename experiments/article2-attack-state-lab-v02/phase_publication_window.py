"""Passive context of a public release, no subject or phase labels.

Timestamps are integer milliseconds. Within each provider an update is
visible only strictly after its complete time bucket plus optional lag.
"""
from collections import defaultdict, deque
from typing import NamedTuple


class Publication(NamedTuple):
    ms: int
    provider: str
    name: str
    version: tuple[int, int, int]


class Notice(NamedTuple):
    repeat: bool
    diverse: bool
    mixed: bool
    parallel: bool
    bump: bool


def consecutive(old, new):
    return (old is not None and old[:2] == new[:2] and
            old[2] + 1 == new[2])


def notices(events, lag=0, drop=None):
    """Emit one Notice for each sorted publication.

    The dropped event still gets a prediction but never enters history.
    An ambiguous previous time bucket does not certify a version increment.
    """
    if (type(lag) is not int or lag < 0 or
            (drop is not None and (type(drop) is not int or drop not in range(4)))):
        raise ValueError('invalid visibility')
    prior = defaultdict(dict)
    window = defaultdict(deque)
    backlog = deque()
    is_patch = {}
    ranks = defaultdict(int)
    last = None
    for event in events:
        if (type(event) is not Publication or type(event.ms) is not int or event.ms < 0
                or any(type(x) is not str or not x for x in (event.provider, event.name))
                or type(event.version) is not tuple or len(event.version) != 3
                or any(type(x) is not int or x < 0 for x in event.version)
                or (last is not None and event <= last)):
            raise ValueError('invalid, duplicate or out of order publication')
        last = event
        while backlog and backlog[0].ms + lag < event.ms:
            u = backlog.popleft()
            h = prior[u.provider]
            stamp, prev = h.get(u.name, (None, None))
            if stamp == u.ms:
                h[u.name] = (stamp, None)
            else:
                h[u.name] = (u.ms, u.version)
            window[u.provider].append(u)
        w = window[event.provider]
        while w and w[0].ms < event.ms - 600000:
            del is_patch[w.popleft()]
        others = [x for x in w if x.name != event.name]
        several = len({x.name for x in others}) >= 2
        previous = prior[event.provider].get(event.name, (None, None))[1]
        yield Notice(len(w) != len(others), several,
                     several and any(x.version != event.version for x in others),
                     len({x.name for x in others if x.version == event.version}) >= 2,
                     several and consecutive(previous, event.version) and
                     any(is_patch[x] for x in others))
        pos = ranks[event.provider]
        if pos % 4 != drop:
            backlog.append(event)
            is_patch[event] = consecutive(previous, event.version)
        ranks[event.provider] += 1
