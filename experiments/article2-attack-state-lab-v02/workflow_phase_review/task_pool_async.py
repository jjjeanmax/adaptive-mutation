"""Passive use-time check for one asyncio loop and one local worker pool.

One task owns exactly one call. The launcher owns the registry. Read the
actual slot and use the verdict synchronously within one loop callback.
"""
import asyncio
import inspect
from dataclasses import dataclass
from time import perf_counter_ns
from weakref import WeakSet

from . import task_pool as pool
from .evaluate import natural, require


@dataclass(frozen=True)
class _Call:
    key: tuple
    task: asyncio.Task
    registered: int
    end: int


def _held(reason, checked=None):
    return dict(phases=pool.ALL.copy(), reason=reason, checked_ns=checked,
                valid_until_ns=None, automatic_defender_action_authorized=False)


class TaskRegistry:
    """One trusted loop. Scope generations to (session, boot, slot)."""

    def __init__(self, clock=perf_counter_ns):
        self._loop = asyncio.get_running_loop()
        self._clock = clock
        self._active = {}
        self._generations = {}
        self._used = WeakSet()
        self._last = -1

    def _time(self):
        stamp = self._clock()
        require(natural(stamp) and stamp >= self._last, "invalid local clock")
        self._last = stamp
        return stamp

    def _live(self, task):
        return (isinstance(task, asyncio.Task) and task.get_loop() is self._loop
                and not task.done() and not task.cancelled() and not task.cancelling())

    @staticmethod
    def _started(task):
        coro = task.get_coro()
        return (inspect.iscoroutine(coro) and inspect.getcoroutinestate(coro)
                in (inspect.CORO_RUNNING, inspect.CORO_SUSPENDED))

    @staticmethod
    def _slot(key):
        require(pool.valid_key(key), "invalid call binding")
        return key[0], key[1], key[5]

    def register(self, key, task, end_ns):
        """Register once before observation. A replacement retires the old slot."""
        require(asyncio.get_running_loop() is self._loop, "foreign loop")
        slot = self._slot(key)
        self._active.pop(slot, None)
        require(key[6] > self._generations.get(slot, 0), "reused generation")
        self._generations[slot] = key[6]
        require(self._live(task) and task not in self._used, "expected a fresh local task")
        stamp = self._time()
        require(natural(end_ns) and stamp < end_ns, "expired registration")
        self._used.add(task)
        call = _Call(tuple(key), task, stamp, end_ns)
        self._active[slot] = call
        task.add_done_callback(lambda completed: self._drop(slot, completed))

    def _drop(self, slot, task):
        call = self._active.get(slot)
        if call is not None and call.task is task:
            del self._active[slot]

    def retire(self, key):
        """Explicitly close this exact call. A late close cannot remove a successor."""
        require(asyncio.get_running_loop() is self._loop, "foreign loop")
        slot = self._slot(key)
        call = self._active.get(slot)
        if call is not None and call.key == tuple(key):
            self._drop(slot, call.task)

    def check(self, packet, expected_digest, binding, occupant, received_ns):
        """Check the current slot, packet and task without handing off to another coroutine."""
        try:
            if asyncio.get_running_loop() is not self._loop:
                return _held("foreign_loop")
            slot = self._slot(binding)
            call = self._active.get(slot)
            if call is None or call.key != tuple(binding) or call.task is not occupant:
                return _held("different_task")
            if not self._live(occupant):
                self._drop(slot, occupant)
                return _held("inactive_task")
            if not self._started(occupant):
                return _held("unconfirmed_start")
            if type(packet) is not dict or type(expected_digest) is not str:
                return _held("invalid_packet")
            initial = self._time()
            current = pool.current(packet, expected_digest, binding, received_ns, initial)
            if current["reason"] != "same_call":
                return _held(current["reason"])
            phases = current["phases"]
            if (len(phases) != 2 or phases[0] != "q0" or phases[1] not in pool.ALL[1:]
                    or phases != packet["answer"]["operation_only"]):
                return _held("unsupported_observation")
            if call.registered >= packet["answer"]["tick"]:
                return _held("late_registration")
            expiry = min(call.end, packet["begin"] + packet["limit"])
            checked = self._time()
            if (self._active.get(slot) is not call or not self._live(occupant)
                    or not self._started(occupant)):
                self._drop(slot, occupant)
                return _held("inactive_task", checked)
            if checked >= expiry:
                return _held("expired", checked)
            return dict(phases=phases, reason="same_task", checked_ns=checked,
                        valid_until_ns=expiry, automatic_defender_action_authorized=False)
        except (RuntimeError, ValueError, TypeError, KeyError, AttributeError,
                IndexError, RecursionError, OverflowError, OSError):
            return _held("invalid_input")
