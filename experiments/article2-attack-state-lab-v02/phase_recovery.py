"""Passive per-task time features. Never infer task ownership from event similarity."""
from statistics import median

from phase_background import BackgroundStream, fragments
from phase_cadence import RollingStream
from phase_order import _code, _groups


def recency(history, end, lookup, relative):
    """Time is measured at receipt. A gap does not itself assign a class."""
    groups = _groups(history, .02)
    parts, known = [], []
    for group in groups:
        pieces = list(fragments(group, lookup))
        parts.extend(pieces)
        if not pieces and end - group[-1][0] > .02:
            known.append(group[-1][0])
    recent = [t for t in known if end - t <= .2]
    age = end - parts[-1][-1][0] if parts else 2.
    features = {'idle': min(age/.4, 1.), 'no_residual': float(not parts),
                'normal_closed': float(bool(recent)), 'normal_count': min(len(recent), 3)/3,
                'normal_since': float(any(end-t < age for t in recent))}
    for ms in (50,100,150,200,250,300,400):
        if age >= ms/1000:
            features[f'pause{ms}'] = 1.
            if recent:
                features[f'normal_pause{ms}'] = 1.
    if relative:
        ends = [g[-1][0] for g in parts]
        gaps = [b-a for a,b in zip(ends,ends[1:]) if b-a > .02][-6:]
        if len(gaps) >= 5:
            for name,scale in [('median',median(gaps)),('max',max(gaps))]:
                ratio = min(age/scale, 3.)
                features['gap_'+name] = scale
                features['relative_'+name] = ratio
                for k in (1.,1.25,1.5,2.):
                    if ratio >= k:
                        features[f'over_{name}_{k}'] = 1.
                        if recent:
                            features[f'normal_over_{name}_{k}'] = 1.
        else:
            features['insufficient_gaps'] = 1.
    return features


class RecoveryStream:
    """The same projection supports fixed 200 ms and overlapping 50 ms cuts."""
    def __init__(self, *, vocabulary, relative, dense=False):
        if type(relative) is not bool or type(dense) is not bool:
            raise ValueError('invalid recovery mode')
        bg = BackgroundStream(vocabulary=vocabulary,extra=True)
        self.lookup = bg.lookup
        self.base = RollingStream(bg) if dense else bg
        self.relative = relative
        self.history = {}

    def close(self, scope):
        self.base.close(scope)
        self.history.pop(scope,None)

    def cut(self, scope, end, events, sources):
        batch = list(events)
        row,status = self.base.cut(scope,end,batch,sources)
        if status=='missing_source':
            self.history.pop(scope,None)
            return row,status
        history = [(t,j) for t,j in self.history.get(scope,()) if t>=round(end-2.,10)]
        history.extend((t,_code(j,False)) for t,j in batch)
        self.history[scope] = history
        if status!='recovering':
            row.update(recency(history,end,self.lookup,self.relative))
        return row,status
