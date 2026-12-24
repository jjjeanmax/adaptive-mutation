"""Passive overlapping estimates using the frozen ordered and background projections."""
from phase_background import fragments, recent, BackgroundStream
from phase_order import _code, _time, _groups, _project, SequenceStream


class RollingStream:
    """One initial 200 ms batch, then disjoint increments of 50 ms.

    A batch contains exactly the newly available observations, sorted by
    receive time. A status describes that batch, not the whole experiment.
    The four most recent increments form the current observation window.
    """
    def __init__(self, base):
        if not isinstance(base, (SequenceStream, BackgroundStream)):
            raise ValueError('unsupported projection')
        self.background = base if isinstance(base, BackgroundStream) else None
        seq = base.stream if self.background else base
        self.config = seq.config.copy()
        self.sizes = seq.sizes
        if self.config != dict(span=.6, gap=.02, ordered=True):
            raise ValueError('expected frozen 600 ms span and 20 ms grouping')
        self.scopes = {}

    def close(self, scope):
        self.scopes.pop(scope, None)

    def cut(self, scope, end, events, sources):
        if not (type(scope) is tuple and len(scope) == 2 and
                all(type(s) is str and s.strip() for s in scope)):
            raise ValueError('expected session and task')
        if not (type(sources) is dict and set(sources) == {'http', 'flow', 'auth'} and
                all(type(v) is bool for v in sources.values())):
            raise ValueError('expected sensor flags')
        step, history, resume = self.scopes.get(scope, (0, [], 0))
        tick = step+1 if step else 4
        if abs(_time(end)-tick*.05) > 1e-10:
            raise ValueError('missing cut or clock reset')
        end = tick*.05
        last = step*.05
        batch = []
        for t, j in events:
            if not last <= _time(t) < end:
                raise ValueError('out-of-order or future record')
            batch.append((t, _code(j, self.sizes)))
            last = t
        if not all(sources.values()):
            self.scopes[scope] = tick, [], tick+16
            return {}, 'missing_source'
        # Identical left context to the original 200 ms stream. No copying
        # of overlapping increments back into history.
        sequence = [(t, j) for t, j in history if t >= round(end-.8, 10)] + batch
        self.scopes[scope] = tick, sequence, resume
        if tick < resume:
            return {}, 'recovering'
        row = _project(sequence, end, **self.config)
        if self.background:
            groups = _groups(sequence, .02)
            row.update(recent(groups, end, 'all_'))
            if self.background.extra:
                parts = (p for g in groups for p in fragments(g, self.background.lookup))
                row.update(recent(parts, end, 'residual_'))
        active = sequence and sequence[-1][0] >= (tick-4)*.05
        return row, 'observed' if active else 'empty_window'
