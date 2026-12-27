"""Experimental variant. Recompute the first query after a pause on this frame."""
from observe239 import job, require, GAP
from observe242 import Session as Local
from phase_request_resume_frame import can_resume, restart_masks


class Session(Local):
    def __init__(self, *args, variant='union', **kwargs):
        super().__init__(*args, **kwargs)
        require(variant in ('union', 'full', 'control'))
        self.variant = variant
        self._closed_frames = {}
        self.categories = ()

    def feed(self, row):
        op = row.get('op') if isinstance(row, dict) else None
        if op == 'close':
            at_close = self._issued.copy()
        out = super().feed(row)
        if self.gap:
            self._closed_frames.clear()
        elif op == 'close':
            grouped = {}
            for entry in row['results']:
                if entry['task'] is not None:
                    owner = job(entry)
                    grouped.setdefault(owner, []).append(at_close.get(entry['token']))
            for owner, frames in grouped.items():
                self._closed_frames.pop(owner, None)
                if (owner in self.histories and all(f is frames[0] for f in frames)
                        and self._frames.current(frames[0])):
                    self._closed_frames[owner] = frames[0]
            if not self.histories:
                self._closed_frames.clear()
        elif op == 'end':
            self._closed_frames.pop(job(row), None)
        elif op == 'seat':
            self._closed_frames = {k:f for k,f in self._closed_frames.items()
                                   if f.slot != row['slot']}
        return out

    def retire(self, frame, *, at):
        closed = super().retire(frame, at=at)
        if closed:
            self._closed_frames = {k:f for k,f in self._closed_frames.items() if f is not frame}
        return closed

    def _issue(self, row, at):
        out = super()._issue(row, at)
        categories = []
        for call, answer in zip(row['calls'], out, strict=True):
            tag = self._resume(call, answer, at)
            categories.append(tag)
            self.diagnostics['resume_' + tag] += 1
        self.categories = tuple(categories)
        return out

    def _resume(self, call, reply, at):
        if reply['binding'] != 'source':
            return 'unbound'
        who, token = job(reply), reply['token']
        hist = self.histories.get(who)
        if hist is None:
            return 'first'
        if at - hist.last <= GAP:
            return 'recent'
        require((reply['main'], reply['fixed']) == (63, 63))
        key = call['before']
        entry = self.tracker.live.get(key)
        frame = self._issued.get(token)
        if not (frame is not None and frame is self._closed_frames.get(who)
                and self.closed_owner.get(key) == who and entry and entry[3]):
            return 'unsupported'
        if not can_resume(at, hist.last, self.change, self.margin, entry[3]):
            return 'boundary'
        if not call['kind']:
            return 'missing_kind'
        if self.variant != 'control':
            choices = restart_masks(self.model, hist.past, call['method'],
                                    call['service'], call['kind'])
            main, fixed = choices[int(self.variant == 'full')]
            reply.update(main=main, fixed=fixed)
            if main.bit_count() == 1:
                self.single.add(token)
        return 'renewed'
