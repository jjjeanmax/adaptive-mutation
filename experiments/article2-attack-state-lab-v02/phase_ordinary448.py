"""Additional training-only ordinary histories. Do not select by evaluation logs."""
from itertools import product, zip_longest

from phase_companion448 import Companion, plausible
from phase_lane_target448 import masks

MODES = ("paired", "carry", "aug", "aug_carry", "safe", "safe_carry", "aug_close")


def simulated(actions, neighbor, parallel):
    for pair in zip_longest(actions, neighbor):
        replies = []
        for lane, op in enumerate(pair):
            if op is None:
                continue
            code = 401 if op == "!" else 200
            yield ("O" if op == "!" else op), code, False
            if parallel:
                replies.append((None, code, lane))
            else:
                yield None, code, lane
        yield from replies


def added(frames):
    seen = set()
    for count, gap, kind, neighbor, parallel in product(
            (1, 3), ("", "G"), "CD", ("GOCGODGOD", "GODGOCGOC"), (False, True)):
        # No successful session from cache or a second G after success.
        commands = "G" + "!"*count + gap + "O" + kind + "GODGOC"
        stream = simulated(commands, neighbor, parallel)
        def allowed():
            for pair in zip_longest(commands, neighbor):
                lanes = tuple(i for i,op in enumerate(pair) if op is not None)
                for i in lanes:
                    yield lanes if parallel else (i,)
        for views, lanes in zip(frames(stream), allowed(), strict=True):
            for view in views:
                for lane in lanes:
                    key = view[lane]
                    if key is not None and key not in seen:
                        seen.add(key)
                        yield key


class Panel:
    def __init__(self, examples, supplement):
        from sklearn.ensemble import ExtraTreesClassifier
        import numpy as np
        x,y = examples
        self.n = len(supplement)
        self.models = []
        for extra in ([], supplement):
            model = ExtraTreesClassifier(n_estimators=48, max_features="sqrt",
                                         min_samples_leaf=2, max_depth=18,
                                         bootstrap=False, random_state=448, n_jobs=1)
            model.fit(np.asarray(x+extra, dtype=np.float32), y+[0]*len(extra))
            self.models.append(model)
        self.table = {None: (0,0,0)}

    def prepare(self, feed):
        import numpy as np
        keys = sorted({key for views in feed for key in views[0]} - self.table.keys())
        if keys:
            x = np.asarray(keys,dtype=np.float32)
            p, a = (m.predict_proba(x) for m in self.models)
            for k, u, v in zip(keys,p,a,strict=True):
                self.table[k] = masks(u)[0], masks(v)[0], plausible(v)

    def issue(self, feed, returned):
        old, new = Companion(), Companion()
        for views, reset in zip(feed, returned, strict=True):
            if reset:
                old.returned()
                new.returned()
            p,a,h = zip(*(self.table[k] for k in views[0]), strict=True)
            b = old.issue(p,p,p)
            n = new.issue(a,h,h)
            def union(x,y):
                return tuple(i|j for i,j in zip(x,y,strict=True))
            yield p,b[1],a,n[1],union(p,a),union(b[1],n[1]),n[-1]
