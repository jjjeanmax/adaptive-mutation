"""Exact call accounting on top of the timed experimental receiver.

The owner supplies a complete immutable ordered group and a local sample
for each invocation. Missing phase messages remain valid unclassified work.
A wrong token, frame or operand cannot add to the byte count on that path.
"""
from phase_request_concurrent_receiver import ConcurrentReceiver, name


class AccountedReceiver(ConcurrentReceiver):
    def submit(self, events, samples, start):
        try:
            calls = events[-1]['calls']
            if not calls or len(calls) != len(samples):
                raise ValueError('incomplete local group')
            pending = {}
            for call, sample in zip(calls, samples, strict=True):
                token = call['token']
                frame, operand, _ = sample
                if (not name(token) or token in pending or
                        not any(frame is f for f in self.frames) or frame.operand is not operand):
                    raise ValueError('invalid local invocation')
                pending[token] = (frame, operand)
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError('invalid accounting input') from exc
        job = super().submit(events, samples, start)
        self._positions = pending
        return job

    def record(self, job, token, frame, operand, length):
        self._active(job)
        expected = self._positions.get(token) if name(token) else None
        if expected is None or expected[0] is not frame or expected[1] is not operand:
            raise ValueError('count not bound to this execution')
        return super().record(job, token, frame, operand, length)

    def finish(self, job, close):
        self._active(job)
        if self._positions.keys() != job.taken:
            raise ValueError('unaccounted position')
        result = super().finish(job, close)
        self._positions = {}
        return result
