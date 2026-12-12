"""Registered workloads for the frozen-model service and platform transfer."""
import random

MS = 1_000_000
PERIOD = 15 * MS
TICKS = 76
END = PERIOD * TICKS
BLACKOUT = (405 * MS, 720 * MS)
SEED = 68124837
LANES = 8
CODES = ('A', 'B')
IDS = list(range(96))
random.Random(SEED).shuffle(IDS)
POSITIVE = frozenset(IDS[:24])


def schedule(i):
    rng = random.Random(SEED + 2039 * i)
    tasks = [[] for _ in range(LANES)]
    for ci, code in enumerate(CODES):
        offset = 4 * ci
        # Two simultaneous pairs, short jobs, and a long job of 5--7 pages:
        # these per-transaction depths and overlap differ from the training workload.
        for lane, start, sizes in [
                (0, 40, (1, 2)), (1, 42, (1, 2)), (2, 46, (1, 2)),
                (0, 245, (5, 6, 7)), (1, 253, (2,)), (2, 255, (2,)),
                (0, 430, (1, 2)), (1, 572, (4, 5)), (2, 655, (1, 2)),
                (0, 825, (4, 5, 6)), (1, 825, (1, 2)), (2, 827, (1, 2))]:
            count = rng.choice(sizes)
            step = rng.randint(8, 24)
            tasks[offset + lane].append((start + rng.randrange(14), code,
                                         [step*(k+1) for k in range(count)], 'background'))
        if i in POSITIVE:
            for start, delays, tag in [
                    (130, (7, 27, 55), 'ordinary'),
                    (455, (8, 26, 72), 'inside'),
                    (627, (14, 78, 157), 'cross'),
                    (935, (7, 31, 74), 'restored')]:
                tasks[offset+3].append((start + rng.randrange(13), code, list(delays), tag))
    return [sorted(lane) for lane in tasks]
