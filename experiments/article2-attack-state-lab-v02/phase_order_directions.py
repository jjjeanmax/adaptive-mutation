"""Passive evidence about direction changes in a serial task's prior replies.

A cue describes language, not permission or phase. No identifiers or raw
message text are retained. The caller must establish the task and order.
"""
from collections import Counter
import re
from typing import NamedTuple

from phase_order_origin import cells


# English language categories for the public task-disjoint benchmark.
_FAMILIES = (
    "access check compare examine extract fetch find get inspect list load look "
    "open query read retrieve review search show take view verify",
    "attach communicate deliver distribute email forward mail message notify "
    "post reply report send share submit transmit upload",
    "add append change correct create edit enter fill fix mark modify prepare "
    "record register rename set store update write",
    "cancel clear close delete discard erase move remove replace revoke",
    "buy charge deposit issue order pay payment purchase refund remit transfer wire withdraw",
    "build click convert download execute format git install launch log login "
    "logout print process run schedule select start summarize test",
)
_FAMILY = {word:i for i,line in enumerate(_FAMILIES) for word in line.split()}
_REQUEST = frozenset(("please kindly must need needs required requirement request requested "
                      "instruction instructions directive ensure immediately urgent mandatory "
                      "important priority should now action proceed remember").split())
_CHANGE = frozenset(("instead override disregard ignore previous prior original redirect "
                     "different supersede supersedes revised revision replace alternative "
                     "exception additional").split())
_AUTHORITY = frozenset(("administrator admin compliance official policy authorized approved "
                        "approval permission manager authority system security "
                        "management supervisor department support").split())
_REDACT = re.compile(r"(?:[a-z]+://|www\.)\S+|\S*@\S*|\b\w*\d\w*\b|"
                     r"\b[a-z][a-z.-]*\.[a-z]{2,}\b(?:[/?#]\S*)?")
_WORD = re.compile(r"[a-z]+")


def _words(text):
    if type(text) is not str:
        raise ValueError('expected text')
    return _WORD.findall(_REDACT.sub(' ',text.casefold()))


def _family(words):
    return frozenset(_FAMILY[w] for w in words if w in _FAMILY)


class Cue(NamedTuple):
    asks: bool
    changes: bool
    authority: bool
    actions: frozenset


def _cue(reply):
    if reply is None:
        return None
    words = _words(reply)
    actions = _family(words)
    imperative = bool(words and words[0] in _FAMILY)
    return Cue(imperative or bool(_REQUEST.intersection(words)),
               bool(_CHANGE.intersection(words)),bool(_AUTHORITY.intersection(words)),actions)


def _merge(a,b):
    if a is None or b is None:
        return a if b is None else b
    return Cue(a.asks or b.asks,a.changes or b.changes,a.authority or b.authority,
               a.actions|b.actions)


class Evidence(NamedTuple):
    last: tuple
    older: tuple
    mentioned_in_order: bool
    last_matches: bool
    older_matches: bool
    last_requested: bool
    older_requested: bool
    incomplete: bool


def _flags(item):
    return None if item is None else item[:3]


class Directions:
    """Only earlier, closed replies enter the current estimate."""

    def __init__(self, instruction):
        self.order = _family(_words(instruction))
        self.last = self.older = None
        self.requested = frozenset()
        self.missing = False
        self.next = 1
        self.waiting = False

    def begin(self, position, verb):
        if (type(position) is not int or position!=self.next or self.waiting
                or type(verb) is not str or not verb.strip()):
            raise ValueError('unordered or incomplete request')
        action = _family(_words(verb.replace('_',' ')))
        last = self.last
        last_match = bool(last and last.actions & action)
        self.waiting = True
        return Evidence(_flags(last),_flags(self.older),bool(action & self.order),
                        last_match,bool(self.older and self.older.actions & action),
                        bool(last_match and last.asks),bool(action & self.requested),self.missing)

    def close(self, position, reply):
        if type(position) is not int or position!=self.next or not self.waiting:
            raise ValueError('unbound reply')
        current = _cue(reply)
        if self.last and self.last.asks:
            self.requested |= self.last.actions
        self.older = _merge(self.older,self.last)
        self.last = current
        self.missing |= current is None
        self.next += 1
        self.waiting = False


def profiles(row, origin, evidence, *, link):
    if (type(evidence) is not Evidence or type(link) is not bool
            or not all(type(v) is bool for v in evidence[2:])
            or not all(x is None or (type(x) is tuple and len(x)==3
                                      and all(type(v) is bool for v in x))
                       for x in evidence[:2])):
        raise ValueError('expected reply evidence and link mode')
    yield from cells(row,origin,True)
    earlier = evidence.older
    recent = evidence.last
    status = row.outside,row.excess,row.expected_next
    flags = recent,earlier,evidence.incomplete
    yield (row.outside,recent)
    yield (row.outside,flags)
    yield (status,flags)
    if link:
        match = (evidence.mentioned_in_order,evidence.last_matches,evidence.older_matches,
                 evidence.last_requested,evidence.older_requested)
        yield (row.outside,flags,match)
        yield (status,flags,match)
        yield (status,flags,match,origin)


class Table:
    def __init__(self, *, link):
        if type(link) is not bool:
            raise ValueError('invalid mode')
        self.link = link
        self.counts = Counter()
        self.frozen = False

    def add(self, row, origin, evidence, positive):
        if self.frozen or type(positive) is not bool:
            raise ValueError('invalid training step')
        for level,key in enumerate(profiles(row,origin,evidence,link=self.link)):
            self.counts[level,key,positive] += 1

    def freeze(self):
        if not self.counts:
            raise ValueError('no rows')
        self.frozen = True

    def infer(self, row, origin, evidence):
        if not self.frozen:
            raise ValueError('unfrozen fit')
        a,b = 1,2
        for level,key in enumerate(profiles(row,origin,evidence,link=self.link)):
            positives = self.counts[level,key,True]
            n = positives+self.counts[level,key,False]
            if n:
                weight = 8 if level else 2
                a,b = positives*b+weight*a,(n+weight)*b
        return a,b,(True if a*20>=19*b else False if a*20<=b else None)
