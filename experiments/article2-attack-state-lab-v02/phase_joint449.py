"""Two-lane phase forecasts at receipt. Never use an inferred lane as history."""
from phase_lane_target448 import masks, OPS, ZERO, DEPTH
from phase_companion448 import plausible


MODES = ("paired", "carry", "aug_carry", "plain", "joint", "pool", "envelope",
         "close", "loss", "blind")
START = 2*len(OPS)
TAIL = ZERO * DEPTH


def features(pair, lane):
    """Orient the feature vector at a possible recipient, never at a role."""
    if type(lane) is not int or lane not in (0,1) or len(pair) != 2:
        raise ValueError("two client views required")
    own, other = pair[lane], pair[1-lane]
    if own is None:
        return None
    if len(own) != START+len(TAIL) or (other is not None and len(own) != len(other)):
        raise ValueError("unexpected history length")
    return own + (TAIL if other is None else other[START:])


def union(a,b):
    return tuple(i | j for i,j in zip(a,b,strict=True))


class Consecutive:
    """A previously delivered set is eligible only until the first return."""
    def __init__(self):
        self.last = None
        self.double = False

    def returned(self):
        self.last = None
        self.double = False

    def issue(self, current):
        # The first column is a non-carry baseline.
        if self.double or len(current) != len(MODES):
            raise ValueError("invalid number of commands or models")
        if any(len(pair) != 2 or not any(pair) or
               any(type(x) is not int or not 0 <= x < 64 for x in pair)
               for pair in current):
            raise ValueError("invalid conditional output")
        if self.last is None:
            self.last = tuple(tuple(p) for p in current)
            return self.last
        if not all(all(p) for p in (*self.last, *current)):
            raise ValueError("incompatible second receipt")
        self.double = True
        return (tuple(current[0]), *(union(a,b) for a,b in
                 zip(current[1:], self.last[1:], strict=True)))


class Joint:
    """Batched pointwise evaluation and the same interface for one receipt."""
    def __init__(self, examples, supplement):
        from sklearn.ensemble import ExtraTreesClassifier
        import numpy as np
        rows,labels = examples
        if len(labels) != len(rows) or set(labels) != set(range(6)):
            raise ValueError("need six labelled phases")
        self.models = []
        self.table = {None: (0,)*7}
        self.sizes = {}
        for tag in ("single", "joint"):
            project = (lambda k:k[:START+len(TAIL)]) if tag=="single" else (lambda k:k)
            x = [project(r) for r in rows]
            added = list(dict.fromkeys(project(r) for r in supplement))
            self.sizes[tag] = len(added)
            for extra in ([],added):
                model = ExtraTreesClassifier(n_estimators=48, max_features="sqrt",
                                             min_samples_leaf=2, max_depth=18,
                                             bootstrap=False, random_state=448, n_jobs=1)
                model.fit(np.asarray(x+extra,dtype=np.float32), labels+[0]*len(extra))
                self.models.append(model)

    def prepare(self, feed):
        import numpy as np
        unique = {features(v,j) for views in feed for v in views for j in (0,1)}
        keys = sorted(unique - self.table.keys())
        if not keys:
            return
        data = np.asarray(keys,dtype=np.float32)
        preds = [model.predict_proba(data[:,:model.n_features_in_]).tolist()
                 for model in self.models]
        for k, (p,a,r,j) in zip(keys,zip(*preds,strict=True),strict=True):
            pooled = [(u+v)/2 for u,v in zip(a,j,strict=True)]
            aug, joint = masks(a)[0], masks(j)[0]
            self.table[k] = (masks(p)[0], aug, masks(r)[0], joint,
                             masks(pooled)[0], aug|joint, plausible(pooled))

    def point(self, views):
        if len(views) != 3:
            raise ValueError("require the full, loss and blind views")
        both = []
        for lane in (0,1):
            full,lost,blind = (self.table[features(v,lane)] for v in views)
            both.append((full[0],*full,lost[3],blind[3]))
        return tuple(zip(*both,strict=True))

    def issue(self, feed, returned):
        step = Consecutive()
        for views, reset in zip(feed,returned,strict=True):
            if reset:
                step.returned()
            if any(features(v,lane) not in self.table for v in views for lane in (0,1)):
                self.prepare((views,))
            yield step.issue(self.point(views))
