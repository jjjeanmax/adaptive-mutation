"""Passive projection of a bounded integer SELECT onto three output fields.

The owner supplies the actual statement's SQLite instruction rows and
guarantees integer bindings x,y,z in [-10**6,10**6] and a single 0/1 flag.
The flag may control branches only. No SQL, bindings or row values are read
by this module. Unsupported or incomplete observations yield None.
"""
from typing import NamedTuple


_Row = tuple[int, int, int]
_FLAG = object()
_LIMIT = (1 << 63) - 1


class Outputs(NamedTuple):
    exact: tuple[_Row, _Row]
    syntax: tuple[_Row, _Row]


class _Form(NamedTuple):
    # Value = x*coeff[0] + y*coeff[1] + z*coeff[2] + coeff[3].
    coeff: tuple[int, int, int, int]
    syntax: int

    def mask(self):
        return sum(1 << i for i, n in enumerate(self.coeff[:3]) if n)


_INPUTS = {
    1: _Form((1, 0, 0, 0), 1),
    2: _Form((0, 1, 0, 0), 2),
    3: _Form((0, 0, 1, 0), 4),
    4: _FLAG,
}


def _combine(op, left, right):
    if not isinstance(left, _Form) or not isinstance(right, _Form):
        return None
    a, b = left.coeff, right.coeff
    if op == 'Multiply':
        if not left.syntax:
            a, b = b, a
        elif right.syntax:
            return None
        coeff = tuple(v * b[3] for v in a)
    else:
        sign = 1 if op == 'Add' else -1
        coeff = tuple(u + sign*v for u, v in zip(a, b))
    # Test every intermediate before cancellation. SQLite could otherwise
    # promote a single subexpression to floating point and destroy exactness.
    if abs(coeff[3]) + 1_000_000 * sum(map(abs, coeff[:3])) > _LIMIT:
        return None
    return _Form(coeff, left.syntax | right.syntax)


def _run(code, flag):
    regs, seen, result = {}, set(), None
    pc = 0
    while 0 <= pc < len(code) and pc not in seen:
        seen.add(pc)
        op, a, b, c = code[pc]
        if result is not None and op != 'Halt':
            return None
        if op in ('Init', 'Goto'):
            if a < 0 or (op == 'Goto' and a) or c or b <= 0:
                return None
            pc = b
            continue
        if op in ('IfNot', 'If'):
            if regs.get(a) is not _FLAG or c not in (0, 1) or not 0 < b < len(code):
                return None
            if bool(flag) == (op == 'If'):
                pc = b
                continue
        elif op == 'Variable':
            if a not in _INPUTS or b <= 0 or c:
                return None
            regs[b] = _INPUTS[a]
        elif op == 'Integer':
            if b <= 0 or c:
                return None
            regs[b] = _Form((0, 0, 0, a), 0)
        elif op in ('Add', 'Subtract', 'Multiply'):
            # VDBE Subtract is P2 minus P1, with the result in P3.
            value = _combine(op, regs.get(b), regs.get(a))
            if c <= 0 or value is None:
                return None
            regs[c] = value
        elif op == 'ResultRow':
            if a <= 0 or b != 3 or c:
                return None
            result = tuple(regs.get(a+i) for i in range(3))
            if not all(isinstance(v, _Form) for v in result):
                return None
        elif op == 'Halt':
            if a or b or c or result is None:
                return None
            return (tuple(v.mask() for v in result),
                    tuple(v.syntax for v in result), seen)
        else:
            return None
        pc += 1
    return None


def compile_outputs(rows):
    """Return exact and syntactic input masks, indexed by flag then column.

    Bit zero denotes ?1, bit one ?2, bit two ?3. Keep each triple together
    when the flag is missing. Per-column branch choices are not independent.
    """
    if type(rows) not in (tuple, list) or not 1 <= len(rows) <= 256:
        return None
    code = []
    for pc, row in enumerate(rows):
        if type(row) not in (tuple, list) or len(row) != 8:
            return None
        idx, op, a, b, c, text, p5, comment = row
        if (type(idx) is not int or idx != pc or type(op) is not str
                or (op == 'Init') != (pc == 0)
                or not all(type(v) is int and -(1 << 31) <= v < (1 << 31)
                           for v in (a, b, c))
                or type(p5) is not int or p5 != 0
                or (comment is not None and type(comment) is not str)):
            return None
        # Some SQLite builds label a numbered parameter in P4.
        if text is not None and (type(text) is not str or
                (text and not (op == 'Variable' and text == '?' + str(a)))):
            return None
        code.append((op, a, b, c))
    lo, hi = _run(code, 0), _run(code, 1)
    if lo is None or hi is None or len(lo[2] | hi[2]) != len(code):
        return None
    return Outputs((lo[0], hi[0]), (lo[1], hi[1]))
