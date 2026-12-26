"""A second training target for a past-only protective phase refinement.

A positive support example needs the same phase at the next assigned call.
This is NOT a guarantee that no transition occurred in the intervening time.
There is no peek at a later call when inferring an answer.
"""
from collections import Counter, defaultdict
from typing import NamedTuple

from phase_request_prior_shape import MIN_COUNT, MIN_FAMILIES, descriptions, ALL


class Target(NamedTuple):
    context: tuple
    phase: int
    following: int | None
    family: str


class Answers(NamedTuple):
    base: int
    code: int
    persistent95: int
    persistent100: int


def keys(context):
    return next((items for items in descriptions(context)
                 if items and items[0][0]=='code'), ())


def learn(rows):
    counts, groups = defaultdict(Counter), defaultdict(set)
    for row in rows:
        for k in keys(row.context):
            counts[k]['all'] += 1
            groups[k].add(row.family)
            if row.following == row.phase:
                counts[k][row.phase] += 1
    return {k:(c['all'], *(c[q] for q in range(6)))
            for k,c in counts.items() if c['all'] >= MIN_COUNT and len(groups[k]) >= MIN_FAMILIES}


def persistence(context, base_table, threshold, stable_table):
    """Return no candidate or the unique prior model vote and its support."""
    for k in keys(context):
        if k not in base_table:
            continue
        row = base_table[k]
        top = max(row)
        if row.count(top)!=1 or 100*top < threshold*sum(row):
            return 0, None
        q = row.index(top)
        support = stable_table.get(k)
        if support is None:
            return 1 << q, None
        return 1 << q, (support[1+q],support[0])
    return 0, None


def acceptance(vote, support):
    if not vote or support is None:
        return False, False
    n, total = support
    if not (type(n) is int and type(total) is int and 0<=n<=total and total>=MIN_COUNT):
        raise ValueError('bad support')
    return n*20 >= total*19, n==total


def project(context, mask, base_table, threshold, stable_table):
    if type(mask) is not int or not 1<=mask<=ALL:
        raise ValueError('bad phase mask')
    if mask==ALL or mask.bit_count()==1:
        return Answers(mask,mask,mask,mask)
    vote, support = persistence(context,base_table,threshold,stable_table)
    if not mask & vote:
        return Answers(mask,mask,mask,mask)
    use, unanimous = acceptance(vote,support)
    return Answers(mask,vote,vote if use else mask,vote if unanimous else mask)
