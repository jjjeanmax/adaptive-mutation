"""Passive context at a single complete alert cut. No case verdicts or task phases.

Entity keys are transient, typed pseudonyms. Missing keys retain their row's
signature. All tied evidence must be supplied together. This module has no
I/O, cross-case identifier memory, or controller interface.
"""
from collections import Counter
from types import MappingProxyType
from typing import NamedTuple

from phase_case_context import BOTH, verdict


class Shape(NamedTuple):
    signature: tuple
    total: int
    counts: tuple

    def features(self):
        return ((), self.total, tuple(int(n>0) for n in self.counts), self.counts)


def views(rows):
    """Return full and two diagnostic projections without retaining any IDs."""
    groups = {}
    for sig, obj in rows:
        if (type(sig) is not tuple or len(sig) != 6 or
                not all(type(v) is str for v in sig)):
            raise ValueError('invalid description')
        entries = groups.setdefault(sig,set())
        if obj is not None:
            if (type(obj) is not tuple or len(obj)!=2 or obj[0]!=sig[4] or
                    not all(type(v) is str and v.strip() for v in obj)):
                raise ValueError('typed entity required')
            entries.add(obj)
    if not groups:
        raise ValueError('missing cut')
    keys = tuple(sorted(groups))
    frequency = Counter(obj for ids in groups.values() for obj in ids)
    drop = min(frequency, key=lambda x:(-frequency[x],x), default=None)
    full = Shape(keys,min(len(frequency),3),tuple(min(len(groups[k]),3) for k in keys))
    loss = Shape(keys,min(len(frequency)-int(drop is not None),3),
                 tuple(min(len(groups[k])-int(drop in groups[k]),3) for k in keys))
    return full, loss, Shape(keys,0,(0,)*len(keys))


def contains(part, full, max_missing):
    """Conservative interval per field. None allows all upward completions."""
    if max_missing is not None and (type(max_missing) is not int or max_missing<0):
        raise ValueError('invalid bound')
    return len(part)==len(full) and all(0<=a<=b<=3 and
        (max_missing is None or b-a<=max_missing) for a,b in zip(part,full))


class Profile:
    """Reference frequencies per first-alert description. No case linkage."""
    def __init__(self, examples):
        buckets = {}
        h = n = 0
        for obs, y in examples:
            if type(obs) is not Shape or type(y) is not int or y not in (0,1):
                raise ValueError('reference examples only')
            h += y
            n += 1
            banks = buckets.setdefault(obs.signature, ({},{},{},{}))
            for bank, key in zip(banks, obs.features(), strict=True):
                a, b = bank.get(key, (0,0))
                bank[key] = a+y,b+1
        if not n:
            raise ValueError('empty training data')
        self.pooled = h,n
        self.banks = MappingProxyType({sig:tuple(MappingProxyType(t) for t in tables)
                                       for sig,tables in buckets.items()})

    def rates(self, obs):
        tables = self.banks.get(obs.signature)
        if tables is None:
            return ((*self.pooled,False),)*4
        plain = tables[0][()]
        out = [(*plain,True)]
        for table, f in zip(tables[1:],obs.features()[1:],strict=True):
            pair = table.get(f)
            out.append((*pair,True) if pair and pair[1]>=20 else (*plain,False))
        return tuple(out)

    def guarded(self, obs, *, max_missing):
        """Keep all decisions reachable by completing a partial count vector.

        Consider seen patterns with enough support and retain the fallback
        if even one compatible vector is unsupported. Coordinates may be
        correlated. The box relaxation can only add alternative decisions.
        """
        counts = obs.counts
        if (len(counts)!=len(obs.signature) or
                any(type(v) is not int or not 0<=v<=3 for v in counts) or
                not contains(counts,counts,max_missing)):
            raise ValueError('invalid vector')
        banks = self.banks.get(obs.signature)
        if banks is None:
            return verdict(*self.pooled)
        size = 1
        for v in counts:
            size *= 1 + min(3-v,3 if max_missing is None else max_missing)
            if size > len(banks[3]):
                break
        result = valid = 0
        for candidate, pair in banks[3].items():
            if pair[1]>=20 and contains(counts,candidate,max_missing):
                valid += 1
                result |= verdict(*pair)
                if result==BOTH:
                    return BOTH
        if valid<size:
            result |= verdict(*banks[0][()])
        return result or BOTH
