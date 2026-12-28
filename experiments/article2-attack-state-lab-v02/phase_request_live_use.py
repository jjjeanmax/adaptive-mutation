"""Passive page-dependence observer for registered, single-read integer receivers.

Trusted host: exact int/bool arguments, one fresh invocation per authenticated
request, immutable approved code, unmodified interpreter and local callback.
The callback never reads frame locals. A label about an incident is not an
output of the bytecode analysis. Unsupported programs return no evidence.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import dis
import sys
from time import perf_counter_ns
from types import CodeType
from typing import NamedTuple

from phase_request_prefix_need import (LIMIT, NEEDED, SATISFIED, UNKNOWN,
                                       Request, Scope, name, natural)

USES, UNUSED = 1, 2


class Map(NamedTuple):
    code: CodeType
    source: int
    # (branch destination, coefficient of the current read)
    paths: tuple


def _combine(op, left, right):
    # Constant, prefix coefficient, page coefficient. Integer arithmetic.
    if op in ('+', '-'):
        sign = 1 if op == '+' else -1
        return tuple(a + sign*b for a, b in zip(left, right))
    if op == '*':
        if left[1:] == (0, 0):
            return tuple(left[0]*b for b in right)
        if right[1:] == (0, 0):
            return tuple(right[0]*a for a in left)
    raise ValueError('unsupported expression')


def _coefficient(path):
    stack = []
    locals_ = {'prefix': (0, 1, 0)}
    called = False
    for i, ins in enumerate(path):
        op, arg = ins.opname, ins.argval
        if op == 'LOAD_CONST' and type(arg) is int:
            stack.append((arg, 0, 0))
        elif op == 'STORE_FAST' and arg != 'read':
            locals_[arg] = stack.pop()
        elif op == 'LOAD_FAST' and arg in locals_:
            stack.append(locals_[arg])
        elif op == 'BINARY_OP':
            right = stack.pop()
            stack.append(_combine(ins.argrepr, stack.pop(), right))
        elif (op == 'CALL' and not called and not stack and arg == 0
              and i >= 2 and path[i-2].opname == 'PUSH_NULL'
              and path[i-1].opname == 'LOAD_FAST' and path[i-1].argval == 'read'):
            stack.append((0, 0, 1))
            called = True
        elif (op == 'RETURN_VALUE' and i == len(path)-1 and called
              and len(stack) == 1 and stack[0][:2] == (0, 1)):
            return stack[0][2]
        elif op == 'PUSH_NULL' and not stack and path[i+2].opname == 'CALL':
            continue
        elif op == 'LOAD_FAST' and arg == 'read' and path[i-1].opname == 'PUSH_NULL':
            continue
        else:
            raise ValueError('unsupported path')
    raise ValueError('no return')


def compile_map(code):
    """Support one diamond before one common call. Never execute receiver code."""
    if (sys.implementation.name != 'cpython' or sys.version_info[:2] != (3, 12)
            or type(code) is not CodeType or code.co_exceptiontable
            or code.co_varnames[:4] != ('prefix', 'target', 'full', 'read')
            or code.co_argcount != 4 or code.co_kwonlyargcount):
        return None
    ops = list(dis.get_instructions(code))
    try:
        jump, = [i for i, op in enumerate(ops) if op.opname == 'POP_JUMP_IF_FALSE']
        skip, = [i for i, op in enumerate(ops) if op.opname == 'JUMP_FORWARD']
        call, = [i for i, op in enumerate(ops) if op.opname == 'CALL']
        offsets = {op.offset: i for i, op in enumerate(ops)}
        other = offsets[ops[jump].argval]
        join = offsets[ops[skip].argval]
        if (not jump < skip < other < join <= call-2 or skip+1 != other
                or any(op.opname not in ('RESUME', 'LOAD_FAST', 'LOAD_CONST',
                                         'COMPARE_OP', 'BINARY_OP')
                       for op in ops[:jump])):
            return None
        paths = []
        for start, stop in ((jump+1, skip), (other, join)):
            coeff = _coefficient(ops[start:stop] + ops[join:])
            if coeff not in (0, 1):
                return None
            paths.append((ops[start].offset, coeff))
        return Map(code, ops[jump].offset, tuple(paths))
    except (ValueError, KeyError, IndexError):
        return None


@dataclass(frozen=True)
class Invocation:
    request: Request
    code: CodeType
    started: int


class Edge(NamedTuple):
    owner: Invocation
    code: CodeType
    source: int
    destination: int
    seen: int


class Observation(NamedTuple):
    use: int
    conflict: bool
    phases: int


def estimate(mask, expected, invocation, mapping, edges, at):
    """expected is a separately validated 278 result with all documents current.

    Revert to the union on disagreement with a tentative routine explanation.
    The older phase alternatives are retained, including in the positive case.
    """
    if not natural(mask) or not 1 <= mask <= 63:
        return Observation(UNKNOWN, False, 63)
    unsure = Observation(UNKNOWN, False, mask)
    if (type(invocation) is not Invocation or type(mapping) is not Map
            or type(edges) is not tuple or len(edges) != 1
            or type(edges[0]) is not Edge or not natural(at)):
        return unsure
    edge = edges[0]
    q = invocation.request
    if (edge.owner is not invocation or edge.code is not mapping.code
            or invocation.code is not mapping.code or not natural(edge.source)
            or not natural(edge.destination) or edge.source != mapping.source
            or type(q) is not Request or type(q.scope) is not Scope
            or not all(map(name, q.scope)) or not name(q.token)
            or not natural(q.position) or not q.position or not natural(q.part)
            or type(q.previous) is not str or q.previous == q.token
            or (not name(q.previous) if q.position > 1 else q.previous != '')
            or not natural(q.at) or not natural(invocation.started) or not natural(edge.seen)
            or not q.at <= invocation.started <= edge.seen < at
            or at-q.at > LIMIT):
        return unsure
    for destination, coefficient in mapping.paths:
        if edge.destination == destination:
            use = USES if coefficient else UNUSED
            valid = type(expected) is int and expected in (NEEDED, SATISFIED)
            conflict = valid and ((expected == NEEDED) != bool(coefficient))
            # q0 is a plausible alternative only for agreed positive need.
            return Observation(use, conflict,
                               mask | int(valid and expected == NEEDED and coefficient))
    return unsure


_current = ContextVar('page_invocation', default=None)


@contextmanager
def observe(invocation):
    events = []
    token = _current.set((invocation, events))
    try:
        yield events
    finally:
        _current.reset(token)


def _branch(code, source, destination):
    current = _current.get()
    if current is not None:
        owner, events = current
        if len(events) < 2:  # exactly one is required
            events.append(Edge(owner, code, source, destination, perf_counter_ns()))


@contextmanager
def monitor(code, tool=4):
    """Own just one unused tool for a local registered receiver, not global events."""
    api = sys.monitoring
    api.use_tool_id(tool, 'page contribution experiment')
    try:
        api.register_callback(tool, api.events.BRANCH, _branch)
        api.set_local_events(tool, code, api.events.BRANCH)
        yield
    finally:
        api.set_local_events(tool, code, 0)
        api.register_callback(tool, api.events.BRANCH, None)
        api.free_tool_id(tool)
