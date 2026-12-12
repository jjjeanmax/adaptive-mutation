"""Periodic local operator output for the registered W-Q3 queue observer."""
import argparse
import os
from pathlib import Path
import queue
import sys
import threading
import time

from workflow_queue_v2.stream import MAX_INPUT_MESSAGES, PERIOD_NS, publish, read_lines
from .method import Session


VERSION = 'W-Q3-local-stream/1'


class DecisionStream:
    version = VERSION
    observer = Session

    def __init__(self, sid, epoch, boot, origin_ns, emit):
        if not boot or type(origin_ns) is not int or origin_ns < 0:
            raise ValueError('invalid clock binding')
        self.binding = (sid, epoch, boot, 'CLOCK_MONOTONIC', origin_ns)
        self.session = self.observer(sid, epoch)
        self.emit = emit
        self.next_tick = origin_ns + PERIOD_NS
        self.stopped = False

    def advance(self, now):
        while not self.stopped and self.next_tick <= now:
            row = self.session.decide(self.next_tick)
            self.emit({'type': 'decision', 'version': self.version, 'binding': self.binding,
                       'tick_ns': self.next_tick, **row})
            self.next_tick += PERIOD_NS

    def ingest(self, event, now):
        self.advance(now)
        if self.stopped:
            return 'closed'
        if not isinstance(event, dict) or type(event.get('binding')) not in (list, tuple):
            return 'invalid_envelope'
        binding = event['binding']
        if len(binding) != len(self.binding) or any(
                type(v) is not type(expected) or v != expected for v, expected in zip(binding, self.binding)):
            return 'foreign_binding'
        kind = event.get('type')
        if kind == 'stop':
            self.stopped = True
            return 'stopped'
        if kind != 'snapshot':
            return 'invalid_envelope'
        stamp = event.get('source_ns')
        # A previous enrollment on the same host may have used the same descriptive SID.
        if type(stamp) is int and stamp < self.binding[-1]:
            return 'before_enrollment'
        return self.session.receive(self.binding[0], self.binding[1], event.get('revision'),
                                    stamp, now, event.get('items'), complete=event.get('complete'))


def main(stream_type=DecisionStream):
    parser = argparse.ArgumentParser(description=f'Periodic local operator output for {stream_type.version}')
    parser.add_argument('--sid', required=True)
    parser.add_argument('--epoch', required=True)
    parser.add_argument('--boot', help='local clock boot identifier (automatically read on Linux)')
    args = parser.parse_args()
    boot = args.boot
    if boot is None:
        path = Path('/proc/sys/kernel/random/boot_id')
        if not path.is_file():
            parser.error('specify --boot for the local monotonic clock')
        boot = path.read_text().strip()

    service = stream_type(args.sid, args.epoch, boot, time.monotonic_ns(), publish)
    pipe = os.fdopen(os.dup(sys.stdin.fileno()), 'rb', buffering=0)
    events = queue.Queue(maxsize=MAX_INPUT_MESSAGES)
    threading.Thread(target=read_lines, args=(pipe,events),daemon=True).start()
    publish({'type':'ready','version':service.version,'binding':service.binding,'period_ns':PERIOD_NS})
    while not service.stopped:
        service.advance(time.monotonic_ns())
        try:
            event = events.get(timeout=max(0,(service.next_tick-time.monotonic_ns())/1e9))
        except queue.Empty:
            continue
        status = service.ingest(event,time.monotonic_ns())
        if status != 'queued':
            publish({'type':'stopped' if status=='stopped' else 'receipt_status',
                     'binding':service.binding,'status':status})


if __name__ == '__main__':
    main()
