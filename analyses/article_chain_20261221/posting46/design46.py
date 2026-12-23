"""Paired, crossed settings. No sample identifiers in decision logic."""
from itertools import product
from random import SystemRandom

OLD = ('clean','order','use','absent','foreign','bad_witness','shared','split')
FAULTS = ('clean','tie','no_need','no_reserve','swap_need','swap_reserve')


def grid():
    return product(range(1,6), OLD, range(2), range(2), FAULTS)


def layout():
    rng = SystemRandom()
    rows = [list(row)+[rng.randrange(2)] for row in grid()]
    rng.shuffle(rows)
    return rows
