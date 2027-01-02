"""Recognise a finite consumer's equality partition before the first read.

Input rows describe counterfactual outputs on synthetic public values.
No role, identifier, outcome, observed operand or elapsed time is accepted.
"""
RULES = ('raw', 'one', 'moving', 'first', 'all', 'direct')


def classes(row):
    """Canonical class labels by order of first appearance."""
    order = {}
    return tuple(order.setdefault(x, len(order)) for x in row)


def separates(row, r):
    # For n >= 3 require exactly two classes, with the singleton at r.
    return len(set(row)) == 2 and row.count(row[r]) == 1


def classify(rule, grid, r):
    """Return True, False or None for a missing or binary-domain witness."""
    if rule not in RULES:
        raise ValueError('bad rule')
    if grid is None:
        return None
    if (type(grid) is not tuple or len(grid) < 2 or type(r) is not int
            or not 0 <= r < len(grid)
            or any(type(a) is not tuple or len(a) != len(grid)
                   or any(type(v) is not int for v in a) for a in grid)):
        raise ValueError('expected a square integer table and in-range sample')
    if len(grid) == 2:
        return None
    if rule == 'raw':
        return len(set(grid)) > 1
    if rule == 'one':
        return separates(grid[r], r)
    if rule == 'moving':
        return len({classes(a) for a in grid}) > 1
    if rule == 'direct':
        # The observed diagonal differs from exactly all off-diagonal cells.
        # Those off-diagonal cells must also agree with each other.
        for i, row in enumerate(grid):
            other = row[(i+1) % len(row)]
            if row[i] == other or any(v != other for j,v in enumerate(row) if i != j):
                return False
        return True
    return all(separates(classes(a), i) for i,a in enumerate(grid))


def estimate(rule, initial, current, r):
    table = initial if rule == 'first' else current
    flag = classify(rule, table, r)
    # A testable assignment for the q0/q3 contrast only, never a permission.
    return flag, 63 if flag is None else (8 if flag else 1)
