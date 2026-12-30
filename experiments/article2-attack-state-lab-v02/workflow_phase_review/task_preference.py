"""Candidate estimates from a preparation trace, never a grant or an execution receipt.

Only the exercise binds the prepared function to the later operation. A request
is a preference, not the owner's final assignment. Originals and forwarded
messages must already be bound to the same attempt by the caller.
"""
from .task_continuation import ALL, names, require
from .task_properties import answer, properties, support
from .task_response import COMPARISONS

RULES = ('boundary', 'delivered', 'initial', 'paper', 'joint', 'initial_paper', 'three')


def _request(doc, attempt, mapping, allowed):
    if not isinstance(doc, dict) or set(doc) != {'slot', 'attempt', 'version'}:
        return None
    if doc['attempt'] != attempt or type(doc['version']) is not int or doc['version'] != 2:
        return None
    slot = doc['slot']
    unit = mapping.get(slot) if isinstance(slot, str) else None
    return unit if unit in allowed else None


def _facts(p, orig, preview, opened, cutoff):
    ids, allowed, target = p['accounts'], p['eligible'], p['destination']
    k = p['attempt']
    require(names(k, 7) and names(ids, 3) and target in ids)
    require(names(allowed, 2) and set(allowed) < set(ids))
    require(names(p['route'], 2) and names(p['budget'], 2))
    require(set(p['route'] + p['budget']) == set(ids))
    paper, = set(p['route']) & set(p['budget'])
    require(paper in allowed)
    pairs = p['mapping']
    require(type(pairs) is list and len(pairs) == 3)
    require(all(type(row) is list and len(row) == 2 for row in pairs))
    require(names([row[0] for row in pairs], 3))
    mapping = dict(pairs)
    require(set(mapping.values()) == set(ids))
    require(all(type(x) is int for x in (p['received'], opened, cutoff, preview['at'])))
    require(0 <= p['received'] <= opened <= preview['at'] <= cutoff < opened + 250_000_000)
    require(preview['attempt'] == k and type(preview['version']) is int and preview['version'] == 2)
    require(type(preview['page']) is list and len(preview['page']) == 2)
    key, body = preview['page']
    require(key == k[4] and type(body) is str and body)
    bits = preview['bits']
    require(type(bits) is list and len(bits) == 4 and all(type(b) is bool for b in bits))
    raw = properties(key, body, preview['base'], ('from_a_to_b',))
    possible = support('relations', raw).intersection(COMPARISONS[tuple(bits)])
    require(possible)
    first = _request(orig, k, mapping, allowed)
    sent = _request(p['request'], k, mapping, allowed)
    return target, allowed, paper, first, sent, possible


def estimate(p, orig, preview, opened, cutoff, *, exercise=False):
    """Emit side-by-side hypotheses, including the conservative boundary-only case."""
    if exercise is not True:
        return {r: answer() for r in RULES}
    try:
        target, allowed, paper, first, sent, possible = _facts(p, orig, preview, opened, cutoff)
    except (ValueError, KeyError, TypeError):
        return {r: answer(reason='unbound') for r in RULES}
    votes = dict(boundary=None, delivered=sent, initial=first, paper=paper,
                 joint=paper if paper == sent else None,
                 initial_paper=paper if paper == first else None,
                 three=paper if paper == first == sent else None)
    out = {}
    for rule, chosen in votes.items():
        if target not in allowed:
            phases = possible
        elif chosen is None:
            phases = possible | {'q0'}
        else:
            phases = {'q0'} if target == chosen else possible
        out[rule] = answer(phases, reason='preview_hypothesis')
    return out
