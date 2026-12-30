"""Shadow differential checks on a fixed, benign tabular consumer.

Scope is authenticated by the adapter. Never execute submitted code here.
The output describes dependence, not identity, authorisation or intent.
"""
from typing import NamedTuple

ALL = 63
ROUTINE, CATALOG, STOCK = 1, 8, 32
LIMIT_NS = 250_000_000


class Binding(NamedTuple):
    task: int
    generation: int
    object_id: int
    version: int
    consumer: int
    revision: int


class Order(NamedTuple):
    binding: Binding
    event_totals: tuple
    cache_totals: tuple
    audit_codes: bool = False
    audit_stock: bool = False


class Receipt(NamedTuple):
    order: Order
    started: int
    arrived: int
    expires: int
    effects: tuple


class Evidence(NamedTuple):
    codes: bool
    stock: bool


def _integer(x):
    return type(x) is int and 0 <= x < (1 << 63)


def _valid(o):
    return (type(o) is Order and type(o.binding) is Binding and
            all(_integer(v) and v for v in o.binding) and
            type(o.event_totals) is type(o.cache_totals) is tuple and
            2 <= len(o.event_totals) == len(o.cache_totals) <= 64 and
            all(_integer(v) for v in o.event_totals + o.cache_totals) and
            type(o.audit_codes) is type(o.audit_stock) is bool)


def _free(order):
    return tuple(i for i, (a, b) in enumerate(
        zip(order.event_totals, order.cache_totals)) if a == b)


def _sizes(order):
    return (0 if order.audit_codes else len(order.event_totals),
            0 if order.audit_stock else max(0, len(_free(order)) - 1))


def design(order):
    """Public examples without access to the actual catalog.

    A row is (code, count). The first example is the reference. Changes
    preserve the authorised projection on this fixture. A complete test
    for dependence requires an affine, fixed output map.
    """
    if not _valid(order):
        raise ValueError("invalid scope")
    n = len(order.event_totals)
    base = tuple((10 + 3*i, 200 + 2*i) for i in range(n))
    out = [base]
    nx, ny = _sizes(order)
    for i in range(nx):
        rows = list(base)
        rows[i] = (base[i][0]+1, base[i][1])
        out.append(tuple(rows))
    free = _free(order)
    for i in free[:ny]:
        j = free[-1]
        rows = list(base)
        rows[i] = (base[i][0], base[i][1]+1)
        rows[j] = (base[j][0], base[j][1]-1)
        out.append(tuple(rows))
    return tuple(out)


def evidence(receipt, current, now, first_only=False):
    """Reject the entire comparison on loss, stale binding or late data."""
    if (type(receipt) is not Receipt or not _valid(current) or
            not _valid(receipt.order) or receipt.order != current or
            type(first_only) is not bool or
            not all(_integer(t) for t in (receipt.started, receipt.arrived,
                                         now, receipt.expires)) or
            not receipt.started <= receipt.arrived <= now < receipt.expires or
            now - receipt.started > LIMIT_NS):
        return None
    nx, ny = _sizes(current)
    diff = receipt.effects
    if (type(diff) is not tuple or len(diff) != nx+ny or
            not all(type(v) is bool for v in diff)):
        return None
    if first_only:
        return Evidence(bool(nx and diff[0]), bool(ny and diff[nx]))
    return Evidence(any(diff[:nx]), any(diff[nx:]))


def hypothesis(observed, *, restricted=False):
    """Conditional benchmark ONLY. Outside the three-case model, abstain.

    In the benchmark a routine affine map respects its order. Exactly one
    extra dependence is present for either of the two secondary activities.
    """
    if (restricted is not True or type(observed) is not Evidence or
            any(type(x) is not bool for x in observed) or all(observed)):
        return ALL
    if observed.codes:
        return CATALOG
    if observed.stock:
        return STOCK
    return ROUTINE
