"""Paired, randomized workloads for pause of publications versus sensor replacement."""
import random

from workflow_queue_transfer_review.design import CODES, LANES, MS, PERIOD, TICKS

SEED = 1732910
BOUNDS = ((330, 570), (435, 780))
MODES = ('delivery_pause', 'sensor_restart')
PAIRS_PER_PROFILE = 12


def assignment(i):
    pair, arm = divmod(i, 2)
    profile, block = divmod(pair, PAIRS_PER_PROFILE)
    return profile, block, MODES[arm]


def order():
    rng = random.Random(SEED)
    pairs = list(range(2 * PAIRS_PER_PROFILE))
    rng.shuffle(pairs)
    result = []
    for pair in pairs:
        arms = [2*pair, 2*pair+1]
        rng.shuffle(arms)
        result.extend(arms)
    return result


def schedule(i):
    profile, block, _ = assignment(i)
    rng = random.Random(SEED + 239*(i//2))
    left, right = BOUNDS[profile]
    lanes = [[] for _ in range(LANES)]
    for ci, code in enumerate(CODES):
        offset = 4*ci
        # Groups of at most two short requests in the first profile; three in the second.
        for lane in range(2+profile):
            for start in (45, left+8, right+65, right+235):
                n = rng.choice((1,2,4,5))
                step = rng.randint(8,15)
                lanes[offset+lane].append((start+rng.randint(0,8), code, [step*(k+1) for k in range(n)], 'background'))
        if block < 8:
            for start, delays, tag in [
                (150,(7,28,64),'ordinary'),
                (left+23,(9,27,64),'inside'),
                (right-75,(12,41,160),'cross'),
                (right+200,(13,35,88),'restored')]:
                lanes[offset+3].append((start+rng.randint(0,6),code,list(delays),tag))
    return [sorted(l) for l in lanes]
