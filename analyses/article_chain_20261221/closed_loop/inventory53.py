"""Future laboratory inventory. Existing ledger48 and approval49 remain frozen."""
from itertools import product
from random import SystemRandom
from uuid import uuid4

from ledger48.stock import SQL, read


def spare_limit(base, inbound, threshold):
    """The third movement is a debit even on the account with spare balance."""
    room = base + inbound - threshold
    if room < 1:
        raise ValueError('no room for a strictly positive debit')
    return min(4, room - 1)


def create(db, layout, *, rng=None):
    rng = SystemRandom() if rng is None else rng
    n = len(layout.CASES)
    groups = [None] * (n * len(layout.BLOCKS))
    db.executescript(SQL)
    with db:
        for i, case in product(range(len(layout.KINDS)), range(n)):
            links = ['aligned', 'aligned', 'rerouted', 'missing']
            rng.shuffle(links)
            for k, link in enumerate(links):
                threshold = rng.randint(8, 24)
                base = rng.randint(25, 45)
                inbound = rng.randint(1, 10)
                excess = rng.randint(0, spare_limit(base, inbound, threshold))
                gap = rng.randint(1, 6)
                balances = (threshold - gap, threshold + excess)
                pairs = []
                for _ in range(2 * len(layout.ARMS)):
                    ref = uuid4().hex
                    boxes = [uuid4().hex, uuid4().hex]
                    for box, end in rng.sample(list(zip(boxes, balances)), 2):
                        db.execute('INSERT INTO positions(box,ref,threshold,visible) VALUES(?,?,?,?)',
                                   (box, ref, threshold, int(link != 'missing')))
                        deltas = (base, inbound, end - base - inbound)
                        if end < 0 or deltas[-1] >= 0:
                            raise ValueError('invalid balance or debit')
                        db.executemany('INSERT INTO movements VALUES(?,?,?)',
                                       [(box, j, amount) for j, amount in enumerate(deltas)])
                    pairs.append(boxes)
                groups[(4 * i + k) * n + case] = dict(pairs=pairs, link=link)
    return groups
