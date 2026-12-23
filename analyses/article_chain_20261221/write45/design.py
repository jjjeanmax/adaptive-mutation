from itertools import product

FAULTS = ('clean','order','use','absent','foreign','bad_witness','shared','split')


def grid():
    return [list(row) for row in product(range(1,6), range(2), range(2), FAULTS, range(5))]
