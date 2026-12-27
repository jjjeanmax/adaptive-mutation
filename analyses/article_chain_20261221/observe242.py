"""Passive 242. Assess the running allocation before declaring a task binding."""
from observe239 import ident, num, require, job
from observe241 import Session as Local
from phase_request_execution_frame import ExecutionFrames


class Session(Local):
    """Serialize events, execution observations and application at one worker.

    Only the worker creates or presents frames. Nothing in the input journal
    may name a frame by its address. `active` cannot authorize a bare token.
    """
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._frames = ExecutionFrames()
        self._sample = {}
        self._issued = {}
        self._local_time = -1

    def _sync(self, at):
        require(not self.failed and num(at) >= max(self.last, self._local_time))
        self._local_time = at

    def open_frame(self, *, slot, generation, operand, at):
        self._sync(at)
        seat = self.seats[ident(slot)]
        require(seat.generation == num(generation, 1) and seat.owner not in self.ended
                and seat.available + self.margin < at and at + self.margin < seat.until)
        return self._frames.open(slot, generation, operand, at)

    def observe(self, *, token, frame, operand, at):
        """Called on entry, before issuance. A second observation is ambiguous."""
        self._sync(at)
        require(ident(token) not in self.seen)
        valid = self._frames.check(frame, operand, at, self.margin)
        if token in self._sample:
            self._sample[token] = None
        else:
            self._sample[token] = (frame, at) if valid else None

    def _revoke(self, frame, at):
        if frame is None:
            return
        for token, entry in tuple(self._issued.items()):
            if entry is frame:
                key = self.session, token
                if key in self.valid_until:
                    self.valid_until[key] = min(self.valid_until[key], at)
                self.single.discard(token)
                del self._issued[token]

    def retire(self, frame, *, at):
        self._sync(at)
        if not self._frames.retire(frame, at):
            return False
        self._revoke(frame, at)
        return True

    def feed(self, row):
        op = row.get('op') if type(row) is dict else None
        # The independent sample can arrive while earlier bind/accept records
        # are waiting in their own stream. It must precede the decision.
        if op in ('issue', 'close', 'gap', 'seat', 'end'):
            self._sync(row['at'])
        out = super().feed(row)
        if op in ('seat', 'end'):
            slot = row['slot'] if op == 'seat' else self.occupants.get(job(row))
            if slot is not None:
                self._revoke(self._frames.forget(slot, row['at']), row['at'])
        if op in ('close', 'gap'):
            self._issued.clear()
        if op == 'gap':
            self._sample.clear()
        return out

    def _resolve(self, call, at):
        token = call['token']
        sample = self._sample.pop(token, False)
        works = self.work.get(token, ())
        state, owner, limit = super()._resolve(call, at)
        if state != 'source' or self.gap:
            return state, owner, limit
        if not sample:
            reason = 'frame_missing' if sample is False else 'frame_invalid'
        else:
            f, stamp = sample
            w, = works
            if not self._frames.current(f) or (f.slot, f.generation) != self.authority[token]:
                reason = 'frame_conflict'
            elif (f.opened + self.margin >= w.entered or w.entered + self.margin >= stamp
                  or stamp + self.margin >= at):
                reason = 'frame_late'
            else:
                self._issued[token] = f
                self.diagnostics['frame_match'] += 1
                return state, owner, limit
        self.diagnostics[reason] += 1
        self.locations[self.authority.pop(token)].remove((self.session, token))
        # Neither the local record nor a conflicting dispatcher may supply a
        # task to this forecast. The independent close will supply its own.
        self.expected.pop(token, None)
        return ('late' if reason == 'frame_late' else 'conflict'), None, 0

    def _issue(self, row, at):
        out = super()._issue(row, at)
        for reply in out:
            if reply['binding'] != 'source':
                reply.update(main=63, fixed=63)
        return out

    def active(self, owner, token, at):
        return False

    def usable(self, *, token, frame, operand, at):
        """Call inside the same critical section as use, with the live operand."""
        if (self.failed or self.gap or type(token) is not str or type(at) is not int
                or at < max(self._local_time, self.last) or not 0 <= at < 1 << 63):
            return False
        self._sync(at)
        if (frame is None or self._issued.get(token) is not frame
                or not self._frames.check(frame, operand, at, self.margin)):
            return False
        return super().active(self.claimed.get(token), token, at)
