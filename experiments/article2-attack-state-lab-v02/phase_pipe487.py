"""Passive two-way delivery to a separate local observer, no data payloads.

Only the frame ordinal, kind and fixed-width phase masks cross the two
anonymous pipes. The worker never sees the service route or a response.
"""
from pathlib import Path
from queue import SimpleQueue
from struct import Struct
from subprocess import Popen, PIPE
import subprocess
import sys
import threading
from time import perf_counter_ns as now

WIDTH = 10
PACKET = Struct('!Q11B')
RETURN = Struct('!Q11BQ')


def validate(seq, frame):
    key, kind, *masks = frame
    if key != seq or kind not in (0, 1) or len(masks) != WIDTH or any(
            type(m) is not int or not 0 <= m <= 63 for m in masks):
        raise ValueError('invalid phase frame')


def receiver(src, dest):
    ordinal = 0
    while True:
        raw = src.read(PACKET.size)
        if not raw:
            return
        frame = PACKET.unpack(raw)
        validate(ordinal, frame)
        # One-use immutable decision, time after actual intake, before reply.
        decision = tuple(frame)
        at = now()
        dest.write(RETURN.pack(*decision, at))
        dest.flush()
        ordinal += 1


class Slot:
    """One local submission. Read the local and returned values just once."""
    def __init__(self, pipe, kind=0):
        self.pipe, self.kind = pipe, kind
        self.payload = self.reply = None
        self.taken = False

    @property
    def published(self):
        return self.payload

    @published.setter
    def published(self, value):
        if self.payload is not None:
            raise ValueError('already published')
        self.payload = value
        self.pipe.submit(self, self.kind, value[3])

    def snapshot(self):
        if self.taken:
            raise ValueError('reused local read')
        self.taken = True
        start = now()
        seen = self.payload
        back = self.reply if seen is not None else None
        return start, seen, now(), back


class Link:
    """The client and the service never wait for the other process."""
    def __init__(self):
        self.queue = SimpleQueue()
        self.lock = threading.Lock()
        self.fault = None
        self.accepting = False
        self.sent = self.received = 0

    def submit(self, slot, kind, masks):
        with self.lock:
            if not self.accepting:
                raise RuntimeError('closed link')
            frame = (self.sent, kind, *masks)
            validate(self.sent, frame)
            self.sent += 1
            self.queue.put((slot, frame, now()))

    def _run(self):
        try:
            while True:
                job = self.queue.get()
                if job is None:
                    return
                slot, frame, start = job
                self.proc.stdin.write(PACKET.pack(*frame))
                self.proc.stdin.flush()
                *got, at = RETURN.unpack(self.proc.stdout.read(RETURN.size))
                if tuple(got) != frame or got[0] != self.received or at < start:
                    raise RuntimeError('unmatched reply or clock')
                # A reader may see None, never a partial tuple. The final
                # timestamp brackets the instant the immutable reply was stored.
                slot.reply = (frame[0], start, at, now())
                slot.after = now()
                self.received += 1
        except BaseException as exc:
            self.fault = exc

    def __enter__(self):
        self.proc = Popen([sys.executable, '-I', '-B', str(Path(__file__).resolve()),
                           '--receiver'], stdin=PIPE, stdout=PIPE,
                          creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        self.accepting = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        try:
            warm = Slot(self,1)
            warm.published = (None,None,None,(0,)*WIDTH,None)
            # Startup only, before any experimental origin.
            from time import sleep
            deadline = now()+10_000_000_000
            while self.received < 1 and self.fault is None and now()<deadline:
                sleep(.001)
            if self.received != 1:
                raise RuntimeError('receiver failed to warm up')
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *exc):
        with self.lock:
            self.accepting = False
            self.queue.put(None)
        self.thread.join(10)
        try:
            if self.thread.is_alive():
                self.proc.kill()
                self.thread.join(2)
                raise TimeoutError('stalled receiver')
            self.proc.stdin.close()
            if self.proc.wait(timeout=5) or self.fault or self.sent != self.received:
                raise RuntimeError('incomplete exchange') from self.fault
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
                self.proc.wait()
            self.proc.stdin.close()
            self.proc.stdout.close()


if __name__ == '__main__':
    if sys.argv[1:] != ['--receiver']:
        raise SystemExit(2)
    receiver(sys.stdin.buffer, sys.stdout.buffer)
