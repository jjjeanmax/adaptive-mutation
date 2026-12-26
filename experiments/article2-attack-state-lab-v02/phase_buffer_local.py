"""Bound, immutable lookup for two permutations. No role data in preparation."""
from itertools import product
from typing import NamedTuple
from phase_buffer_lineage import ALL, TTL, Mandate, _valid, _ns, _permutation


class Table(NamedTuple):
    mandate: Mandate
    values: tuple


def _bit(pair):
    if (type(pair) is tuple and len(pair)==2 and
            type(pair[0]) is int and type(pair[1]) is int and
            pair[0] in (0,1) and pair[1] in (0,1)):
        return pair[0] * 2 + pair[1]
    return None


def prepare(mandate):
    """Build before the first source page. Entries are dependency flags."""
    if not (type(mandate) is Mandate and _valid(mandate.binding)
            and _permutation(mandate.rows, 2) and _ns(mandate.registered)):
        return None
    expected = mandate.rows[0]
    return Table(mandate, tuple((a ^ c ^ expected, b ^ d ^ expected)
                                for a,b,c,d in product((0,1), repeat=4)))


def local(table, binding, origin, use, *, start, seen, exercise=False,
          allow_routine_error=True):
    """Only for direct local access to both full maps of the current buffer.

    Caller owns the prepared table and confirms complementary second rows
    and a live invocation. No untrusted table or asynchronous packet input.
    """
    if not (type(table) is Table and _valid(binding)
            and table.mandate.binding == binding and _ns(start) and _ns(seen)
            and table.mandate.registered < start < seen < start+TTL):
        return ALL
    i,j = _bit(origin),_bit(use)
    if i is None or j is None or exercise is not True:
        return ALL
    key,value = table.values[4*i+j]
    mask = ((1,32),(8,ALL))[key][value]
    return mask if allow_routine_error is False else mask | 1
