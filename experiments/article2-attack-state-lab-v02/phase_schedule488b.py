"""Passive per-context lifetime tracking for a single asyncio loop.

Events come from the task factory and the timer scheduler. The tracker sees
neither the input nor any callback identity, result, phase or expected count.
Assumes every continuation is a descendant task or timer inheriting scope.
"""
import asyncio
from contextvars import Context, ContextVar
from time import sleep
from weakref import ref

CURRENT = ContextVar('assignment', default=None)


class Activity:
    """One event loop thread, immutable subscriptions, first notification only."""
    def __init__(self, post):
        self._post = post
        self._live = {}
        self._sent = set()

    def add(self, owner, timer=False):
        first = owner not in self._live
        if first and timer:
            raise ValueError('initial assignment must be a task')
        state = self._live.setdefault(owner, [0, 0])
        state[int(timer)] += 1
        return first

    def _emit(self, owner, name):
        if (owner, name) not in self._sent:
            self._sent.add((owner, name))
            self._post((owner, name))

    def done(self, owner, *, timer=False, first=False):
        counts = self._live[owner]
        if counts[int(timer)] <= 0:
            raise ValueError('duplicate completion')
        counts[int(timer)] -= 1
        if first:
            self._emit(owner, 'root')
        if not counts[0]:
            self._emit(owner, 'tasks')
            if not counts[1]:
                self._emit(owner, 'scope')


class _Clock:
    # BaseEventLoop's dispatch algorithm only needs a timer in this local test.
    def select(self, timeout):
        if timeout is None:
            raise RuntimeError('no runnable work or outstanding timers')
        if timeout:
            sleep(timeout)
        return ()


class Scheduled(asyncio.BaseEventLoop):
    """Timer and task dispatch for the in-memory loop. No I/O handlers."""
    def __init__(self, post=None):
        super().__init__()
        self._activity = Activity(post) if post else None
        self._owned = {}
        self._running_timer = None
        self._selector = _Clock()
        if post:
            self.set_task_factory(self._make)

    def _process_events(self, events):
        if events:
            raise RuntimeError('no external I/O allowed')

    @staticmethod
    def _key(context):
        return CURRENT.get() if context is None else context.get(CURRENT)

    def _make(self, loop, coro, *, context=None):
        owner = self._key(context)
        task = asyncio.Task(coro, loop=loop, context=context)
        if owner is not None:
            first = self._activity.add(owner)
            task.add_done_callback(lambda _: self._activity.done(owner, first=first),
                                   context=Context())
        return task

    def call_at(self, when, callback, *args, context=None):
        owner = self._key(context) if self._activity else None
        if owner is None:
            return super().call_at(when, callback, *args, context=context)

        def invoke():
            self._running_timer = weak()
            try:
                callback(*args)
            finally:
                self._running_timer = None
                self._retire(weak())

        handle = super().call_at(when, invoke, context=context)
        weak = ref(handle)
        self._owned[handle] = owner
        self._activity.add(owner, timer=True)
        return handle

    def _retire(self, handle):
        owner = self._owned.pop(handle, None)
        if owner is not None:
            self._activity.done(owner, timer=True)

    def _timer_handle_cancelled(self, handle):
        super()._timer_handle_cancelled(handle)
        if self._running_timer is not handle:
            self._retire(handle)
