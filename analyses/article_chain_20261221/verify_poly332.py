"""Independent finite-difference check. Run python -I -B verify_poly332.py.

Each inner output is a variable or a binary operation on two variables.
The outer operation therefore has degree at most four. Values on the 35
points (1+i,1+j,1+k) with i+j+k <= 4 determine all Newton coefficients.
The mixed differences of total orders 3 and 4 vanish exactly for degree
at most two. This checks this short family, not an arbitrary expression tree.
No measured records, labels, or timing results are read.
"""
from collections import Counter
from itertools import permutations, product
import json
from math import comb
from pathlib import Path
import sys

LAB = Path(__file__).resolve().parents[2] / "experiments/article2-attack-state-lab-v02"
sys.path.insert(0, str(LAB))
import phase_prepared_result as model


OPS = {"+": int.__add__, "-": int.__sub__, "*": int.__mul__}
VARS = "xyz"
EXPRS = tuple(VARS) + tuple(product(OPS, VARS, VARS))
SHIFTS = [s for s in product(range(5), repeat=3) if sum(s) <= 4]
POINTS = [tuple(x + 1 for x in s) for s in SHIFTS]
SCOPE = model.Scope(1, 2, 3, 4, 5, 6)


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def stencil(t):
    """Coefficients of the mixed forward difference of multi-order t."""
    i, j, k = t
    for pos, (x, y, z) in enumerate(SHIFTS):
        if x <= i and y <= j and z <= k:
            sign = (-1) ** (i + j + k - x - y - z)
            yield pos, sign * comb(i, x) * comb(j, y) * comb(k, z)


STENCILS = [tuple(stencil(t)) for t in SHIFTS if sum(t) > 2]


def quadratic_or_lower(values):
    return all(sum(values[j] * c for j, c in row) == 0 for row in STENCILS)


def vector(expr, columns):
    if isinstance(expr, str):
        return columns[VARS.index(expr)]
    op, a, b = expr
    return tuple(map(OPS[op], vector(a, columns), vector(b, columns)))


def probe_label(points, columns, targets):
    matched = [code for code, values in targets.items()
               if all(columns[p] == values[p] for p in points)]
    return matched[0] if len(matched) == 1 else 63


def algebra():
    # Keep the diagnostic probes outside the 35-point identity test.
    points = POINTS + [(1, 1, 1), (6, 2, 3), (2, 3, 5)]
    coords = list(zip(*points))
    inner = {e: vector(e, coords) for e in EXPRS}
    targets = {1: tuple(y * z for _, y, z in points), 8: coords[0], 32: coords[1]}
    full = {values[:35]: code for code, values in targets.items()}
    require(len(POINTS) == 35 and len(STENCILS) == 25 and len(full) == 3, "design")
    counts = Counter()
    errors = Counter()
    # Ordered slots keep orientation explicit. Equivalent expressions can recur.
    for left, right in permutations(VARS, 2):
        for op, a, b in product(OPS, EXPRS, EXPRS):
            slots = dict(zip(VARS, VARS))
            slots[left], slots[right] = a, b
            transforms = tuple(slots.values())
            reduction = (op, left, right)
            program = model.Program(SCOPE, 1, transforms, reduction)
            values = vector(reduction, [inner[e] for e in transforms])
            ready = model.prepare(program, 1, 7)
            valid = quadratic_or_lower(values)
            require((ready is not None) == valid, ("degree", program))
            if not valid:
                counts["above_two"] += 1
                continue
            exact = full.get(values[:35], 63)
            probes = probe_label((-3, -2), values, targets)
            separate = probe_label((-1,), values, targets)
            copy = program._replace()
            got = model.current(ready, copy, 2, 2)
            require(got[1:] == (probes, exact, separate), ("values", program, got))
            counts[str(exact)] += 1
            if exact == 63:
                errors["two_probes"] += int(probes != 63)
                errors["one_probe"] += int(separate != 63)
            else:
                require(separate == exact, ("separation", program))
    require(counts == {"above_two": 2430, "1": 120, "8": 120, "32": 120,
                       "63": 13410}, counts)
    return dict(cases=sum(counts.values()), classifications=dict(counts),
                unsupported_given_a_single_kind=dict(errors))


def boundaries():
    program = model.Program(SCOPE, 1, tuple(VARS), "x")
    ready = model.prepare(program, 10, 500_000_000)
    unknown = (63,) * 4
    times = (10, 20, 249_999_999, 250_000_000, 250_000_019, 250_000_020,
             500_000_000, False)
    for invoked, now in product(times, repeat=2):
        valid = (type(invoked) is int and type(now) is int
                 and 10 < invoked <= now < 500_000_000 and now - invoked < 250_000_000)
        expected = (8, 63, 8, 8) if valid else unknown
        require(model.current(ready, program, invoked, now) == expected, (invoked, now))
    for field in SCOPE._fields:
        altered = program._replace(scope=SCOPE._replace(**{field: 99}))
        require(model.current(ready, altered, 11, 11) == unknown, field)
    short_scope = tuple.__new__(model.Scope, (1, 2))
    malformed = program._replace(scope=short_scope)
    require(model.prepare(malformed, 1, 7) is None, "truncated scope")
    require(model.current(ready, malformed, 11, 11) == unknown, "scope at use")
    short_program = tuple.__new__(model.Program, (SCOPE, 1))
    require(model.prepare(short_program, 1, 7) is None, "truncated program")
    short_ready = tuple.__new__(model.Ready, (program, 10))
    require(model.current(short_ready, program, 11, 11) == unknown, "truncated receipt")
    cubic = ("*", ("*", "x", "y"), "z")
    cancel = program._replace(reduction=("+", "x", ("-", cubic, cubic)))
    require(model.prepare(cancel, 1, 7) is None, "degree before cancellation")
    return dict(clock_pairs=len(times) ** 2, altered_scope_fields=len(SCOPE),
                truncated_types=3, intermediate_degree_checked=True)


if __name__ == "__main__":
    print(json.dumps({"algebra": algebra(), "boundaries": boundaries()}, sort_keys=True))
