"""Only the allocating node chooses roles. All ids are opaque."""
from itertools import product
from random import Random
from uuid import UUID

ARMS = ('static', 'phase', 'linked', 'direct', 'reactive')
CASES = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
KINDS = ('items', 'access', 'find', 'channel', 'retain')
N = 2 * len(KINDS) * len(CASES) * 2 * len(ARMS)


def schedule(seed):
    rng = Random(seed)
    def uid():
        return UUID(int=rng.getrandbits(128),version=4).hex
    seeds = [rng.randrange(2**30) for _ in KINDS]
    jobs = list(product(range(10), CASES, (False,True), ARMS))
    rng.shuffle(jobs)
    for i,case,extra,arm in jobs:
        who = dict(session=uid(),task=uid(),operation=uid())
        expected, other = uid(), uid()
        box = other if extra and case!='shadow' else expected
        grant = None if case=='missing' else other if case=='wrong' else expected
        job = dict(kind=KINDS[i//2], history='se' if (i//2)%2 else 'es', keep='es'[i%2],
                   after=case if case in ('flip','both') else 'same', target=box, gap=case=='gap',
                   destination='left', retry='wait', change=False, proactive=arm!='reactive')
        yield dict(identity=who,job=job,grant=grant,policy=arm,seed=seeds[i//2],
                   distorted=uid() if case=='conflict' else None,expected=expected,
                   case=case,block=i,extra=extra,reference='q'+str(i//2+1 if extra else 0))
