"""240C. An execution ID cannot order alias rotations within the current group."""
from observe239 import job, require
from observe240 import Session as ScheduledSession


class Session(ScheduledSession):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.closed_owner = {}

    def _issue(self, row, at):
        out = super()._issue(row, at)
        for q, reply in zip(row['calls'], out, strict=True):
            if reply['binding']!='source':
                continue
            # A matching pair of current execution records establishes the
            # attempt but cannot turn an unseen service key into past history.
            prior = self.closed_owner.get(q['before'])
            if prior is None or prior!=job(reply):
                self.diagnostics['key_unseen' if prior is None else 'changed_attempt'] += 1
                reply['main'] = reply['fixed'] = 63
                self.single.discard(reply['token'])
        return out

    def _close(self, row, at):
        super()._close(row, at)
        if self.gap:
            self.closed_owner.clear()
            return
        for obs in row['results']:
            self.closed_owner.pop(obs['before'], None)
            who = None if obs['task'] is None else job(obs)
            self.closed_owner[obs['after']] = who
        require(self.closed_owner.keys()==self.tracker.live.keys())
