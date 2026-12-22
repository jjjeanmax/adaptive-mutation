"""Cross the next dependency with mechanism. Opaque keys never encode a block."""
from itertools import product
from random import Random
from uuid import UUID

ARMS = ('P0', 'G_use', 'G_new', 'G_obs', 'Pstate', 'PI_obs', 'PI_phase', 'oracle')
KINDS = ('items', 'access', 'find', 'channel', 'retain')


def schedule(seed):
    rng = Random(seed)
    def uid():
        return UUID(int=rng.getrandbits(128), version=4).hex
    roles = [(rng.choice(['left','right']),rng.randrange(2**30)) for _ in KINDS]
    jobs = list(product(range(10), (False,True), ARMS))
    rng.shuffle(jobs)
    for index, extra, arm in jobs:
        i = index // 2
        expected, pair_seed = roles[i]
        other = 'left' if expected=='right' else 'right'
        identity = dict(session=uid(), task=uid(), operation=uid())
        job = dict(kind=KINDS[i], history='se' if i%2 else 'es', need='es'[index%2],
                   retry='wait', destination=other if extra else expected, change=False)
        yield dict(identity=identity, block=index, seed=pair_seed, policy=arm, extra=extra,
                   reference='q'+str(i+1 if extra else 0), expected=expected, mandate=expected, job=job)
