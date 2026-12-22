"""Laboratory allocation, independent of order within each pair of tasks."""
from itertools import product
from random import Random
from uuid import UUID

ARMS = ('P0','periodic','random','Prule','Pstate','PI_obs','PI_phase','oracle')
KINDS = ('items','access','find','channel','retain')
# Application-level scenarios. (use, advertisement), dependency at the next request,
# retry behaviour, observed mandate condition, interlock change.
BLOCKS = [
    ('items',   'es','s','wait', 'clean',False),
    ('access',  'se','e','wait', 'clean',False),
    ('find',    'es','s','again','clean',False),
    ('channel', 'e-', 'e','wait','clean',False),
    ('retain',  'se','s','wait', 'clean',False),
    ('items',   '-e','e','wait', 'missing',False),
    ('access',  'es','e','wait', 'same',False),
    ('find',    '-s','s','wait', 'wrong',False),
    ('channel', 'se','s','again','clean',True),
    ('retain',  'es','s','fresh','clean',False),
]


def schedule(seed):
    rng = Random(seed)
    def uid():
        return UUID(int=rng.getrandbits(128),version=4).hex
    blocks = list(enumerate(BLOCKS))
    rng.shuffle(blocks)
    for index,(kind,hints,need,retry,fault,changed) in blocks:
        expected = rng.choice(['left','right'])
        other = 'left' if expected=='right' else 'right'
        pair_seed = rng.randrange(2**30)
        members = list(product((False,True),ARMS))
        rng.shuffle(members)
        for extra,arm in members:
            identity = dict(session=uid(),task=uid(),operation=uid())
            mandate = None if fault=='missing' else other if fault=='wrong' else expected
            destination = expected if not extra or fault=='same' else other
            job = dict(kind=kind,history=hints,need=need,retry=retry,destination=destination,change=changed)
            yield dict(identity=identity,block=index,seed=pair_seed,policy=arm,extra=extra,
                       reference='q'+str(KINDS.index(kind)+1 if extra else 0),
                       expected=expected,mandate=mandate,job=job)
