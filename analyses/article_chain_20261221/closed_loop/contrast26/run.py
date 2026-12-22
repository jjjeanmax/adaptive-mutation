"""Isolated adapter for the frozen laboratory service, three entrusted guests only."""
from pathlib import Path
from types import FunctionType

from reservation import run as original, monitor
from reservation.layout import KINDS, CASES
from reservation.sink import check
import operation_control
from contrast26 import layout

BASE = Path(__file__).resolve().parent
PLAN = original.digest((BASE/'PLAN.md').read_bytes().replace(b'\r\n', b'\n'))
check((KINDS, CASES) == (layout.KINDS, layout.CASES))


def pins():
    paths = [BASE/'layout.py', BASE/'run.py', BASE/'PLAN.md', BASE.parent/'operation_control.py']
    return dict(original.pins(), **{p.relative_to(BASE.parent).as_posix():
        original.digest(p.read_bytes().replace(b'\r\n', b'\n')) for p in paths})


def view(order, first, receipt):
    assignment = order['reply']['answer']
    return assignment['policy'], assignment['seed'], monitor.view(order, first, receipt)


def estimate(who, window, tick):
    policy, seed, records = window
    check(policy in layout.ARMS)
    if policy == 'phase':
        result = monitor.estimate(who, records, tick)
        selected = monitor.action(policy, who, records, tick, result, seed)
    else:
        # The receiver requires a non-empty phases field. Neither comparator
        # consumes a predicted mechanism, phase, or an answer from the estimator.
        result = dict(valid=True, phases=list(monitor.PHASES), mechanism=None,
                      dependency=None, reason=policy, facts=None)
        selected = 'a0'
        try:
            monitor.check_inputs(who, records, tick)
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            result.update(valid=False, reason='invalid')
        else:
            if policy == 'observable':
                selected = operation_control.direct(records, tick)
    return dict(result, selected=selected, policy=policy)


def action(arm, who, window, tick, answer, seed):
    check(arm == window[0] == answer['policy'] and seed == window[1])
    check(answer['selected'] in ('a0', 'aS', 'aE'))
    return answer['selected']


def isolated(fn, **changes):
    """Reuse the original function body without writing to shared module globals."""
    check(set(changes) <= fn.__globals__.keys())
    return FunctionType(fn.__code__, dict(fn.__globals__, **changes),
                        fn.__name__, fn.__defaults__, fn.__closure__)


class _Sources:
    def __truediv__(self, filename):
        check(filename in original.FILES)
        return (BASE if filename == 'layout.py' else original.BASE) / filename


class Peer(original.Peer):
    __init__ = isolated(original.Peer.__init__, BASE=_Sources())


collect = isolated(original.collect, N=layout.N, estimate=estimate, view=view, action=action)
_execute = isolated(original.execute, PLAN=PLAN, pins=pins, Peer=Peer, collect=collect)


def execute(folder, *clients):
    check(len(clients) == 3)
    _execute(Path(folder), *clients)
