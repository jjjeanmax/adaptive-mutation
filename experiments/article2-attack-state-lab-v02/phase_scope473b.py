"""One generation, dynamically spawned tasks and offloaded computations.

Methods run on a single asyncio loop. The enclosing trusted scheduler calls
close_group only after leaving its TaskGroup. Each independent offload must
be submitted here while that group is live. A cancelled asyncio awaiter
does not release the concurrent future. Retirement is not a phase label.
"""
import asyncio


class Scope:
    def __init__(self, on_retire):
        if not callable(on_retire):
            raise TypeError('missing recipient')
        self._loop = asyncio.get_running_loop()
        self._workers = set()
        self._closed = False
        self._on_retire = on_retire

    @property
    def retired(self):
        return self._on_retire is None

    def _check(self):
        if asyncio.get_running_loop() is not self._loop:
            raise RuntimeError('wrong event loop')

    def submit(self, pool, fn, *args):
        self._check()
        if self._closed:
            raise RuntimeError('generation closed')
        work = pool.submit(fn, *args)
        self._workers.add(work)
        work.add_done_callback(self._notice)
        return asyncio.wrap_future(work, loop=self._loop)

    def _notice(self, work):
        self._loop.call_soon_threadsafe(self._finished, work)

    def _finished(self, work):
        if work in self._workers and work.done():
            self._workers.remove(work)
            self._publish()

    def close_group(self):
        self._check()
        if self._closed:
            raise RuntimeError('already closed')
        self._closed = True
        self._publish()

    def _publish(self):
        if self._closed and not self._workers and not self.retired:
            callback, self._on_retire = self._on_retire, None
            callback(self)
