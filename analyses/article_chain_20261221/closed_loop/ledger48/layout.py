"""Inputs from the recorder exist before the source chooses order or identifiers."""
from itertools import product
from random import Random
from uuid import UUID

ARMS = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')
CASES = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
KINDS = ('items', 'access', 'find', 'channel', 'retain')
BLOCKS = tuple(product(KINDS, ('es', 'se'), ('e', 's')))
N = len(BLOCKS)*len(CASES)*2*len(ARMS)


def schedule(seed, stock):
    rng = Random(seed)

    def uid():
        return UUID(int=rng.getrandbits(128), version=4).hex

    keys = list(product(range(len(BLOCKS)), CASES, (False, True)))
    seeds = {key: rng.randrange(2**30) for key in keys}
    assignments = list(product(keys, ARMS))
    rng.shuffle(assignments)
    for (block, case, extra), arm in assignments:
        kind, history, keep = BLOCKS[block]
        who = dict(session=uid(), task=uid(), operation=uid())
        group = stock[block*len(CASES) + CASES.index(case)]
        j = int(extra)*len(ARMS) + ARMS.index(arm)
        need, spare = group['pairs'][j]
        link = group['link']
        expected, other = (spare, need) if link == 'rerouted' else (need, spare)
        target = other if extra and case != 'shadow' else expected
        grant = None if case == 'missing' else other if case == 'wrong' else expected
        job = dict(kind=kind, history=history, keep=keep, target=target,
                   after=case if case in ('flip', 'both') else 'same', gap=case == 'gap',
                   destination='left', retry='wait', change=False, proactive=True)
        yield dict(identity=who, job=job, grant=grant, policy=arm, seed=seeds[block, case, extra],
                   distorted=uid() if case == 'conflict' else None, expected=expected,
                   case=case, block=block, extra=extra, link=link,
                   reference='q'+str(KINDS.index(kind)+1 if extra else 0))
