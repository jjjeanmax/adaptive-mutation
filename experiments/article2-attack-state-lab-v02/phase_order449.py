"""Streaming order evidence. A return updates only subsequent forecasts."""
from phase_lane_target448 import masks
from phase_joint449 import START, TAIL, union

MODES = ("paired", "carry", "aug_carry", "last", "coarse", "compact",
         "cover", "consensus", "stable", "loss", "blind")
WIDTH = START+len(TAIL)


def attach(views,last):
    if last is not None and (type(last) is not int or last not in (0,1)):
        raise ValueError("invalid most recent return")
    if len(views) != 3 or any(len(view)!=2 for view in views):
        raise ValueError("require two lanes and three views")
    def orient(view,i):
        this, other = view[i],view[1-i]
        if this is None:
            return None
        if len(this)!=WIDTH or (other is not None and len(other)!=WIDTH):
            raise ValueError("invalid length")
        bits = tuple(other[k] for k in (16,21,24)) if other is not None else (0,0,0)
        return this + bits + (0 if last is None else 1 if last==i else -1,)
    return tuple(tuple(orient(view,i) for i in (0,1)) for view in views)


def ordered(frames, events):
    last = None
    def observed():
        nonlocal last
        for op, status, flag in events:
            if op is None:
                last = flag
            yield op,status,flag
    for views in frames(observed()):
        yield attach(views,last)


def project(row,kind):
    own = row[:WIDTH]
    if kind == "single":
        return own
    if kind == "last":
        return own + row[-1:]
    if kind == "coarse":
        return row[:-1]
    if kind == "compact":
        return row
    raise ValueError(kind)


class Latest:
    def __init__(self, examples, supplement):
        from sklearn.ensemble import ExtraTreesClassifier
        import numpy as np
        rows,labels = examples
        if len(labels)!=len(rows) or set(labels)!=set(range(6)):
            raise ValueError("incomplete training")
        self.models = {}
        self.table = {None: (0,)*8}
        self.sizes = {}
        for tag in ("single", "last", "coarse", "compact"):
            x = [project(r,tag) for r in rows]
            added = list(dict.fromkeys(project(r,tag) for r in supplement))
            self.sizes[tag] = len(added)
            for name,extra in ([("paired",[])] if tag=="single" else [])+[(tag,added)]:
                model = ExtraTreesClassifier(n_estimators=48, max_features="sqrt",
                                             min_samples_leaf=2, max_depth=18,
                                             bootstrap=False, random_state=448, n_jobs=1)
                model.fit(np.asarray(x+extra,dtype=np.float32), labels+[0]*len(extra))
                self.models[name] = model

    def prepare(self,feed):
        import numpy as np
        keys = sorted({key for views in feed for v in views for key in v}-self.table.keys())
        if not keys:
            return
        preds = []
        for name,model in self.models.items():
            tag = "single" if name=="paired" else name
            batch = np.asarray([project(r,tag) for r in keys],dtype=np.float32)
            preds.append(model.predict_proba(batch).tolist())
        enlarged = sorted({k[:-1]+(i,) for k in keys if k[-1] for i in (0,-1,1)})
        union = {}
        if enlarged:
            probs = self.models["compact"].predict_proba(np.asarray(enlarged,dtype=np.float32))
            for k, p in zip(enlarged,probs,strict=True):
                union[k[:-1]] = union.get(k[:-1],0) | masks(p)[0]
        for k, (p,a,l,c,j) in zip(keys,zip(*preds,strict=True),strict=True):
            pooled = [(u+v+w)/3 for u,v,w in zip(a,l,j,strict=True)]
            aug, joint = masks(a)[0], masks(j)[0]
            stable = union[k[:-1]] if k[-1] else joint
            self.table[k] = (masks(p)[0],aug,masks(l)[0],masks(c)[0],joint,
                             aug|joint,masks(pooled)[0],stable)

    def point(self,views):
        if len(views)!=3 or any(len(v)!=2 for v in views):
            raise ValueError("two conditional forecasts required")
        def select(i):
            full,lost,blind = (self.table[v[i]] for v in views)
            return (full[0],*full,lost[4],blind[4])
        return tuple(zip(select(0),select(1),strict=True))

    def issue(self,feed,returned):
        prior = None
        double = False
        for views, reset in zip(feed,returned,strict=True):
            if reset:
                prior, double = None, False
            if any(k not in self.table for v in views for k in v):
                self.prepare((views,))
            result = self.point(views)
            # Update the three controls with the same carry as in 449.
            if len(result)!=len(MODES):
                raise ValueError("unexpected number of methods")
            if double or not all(any(pair) for pair in result):
                raise ValueError("invalid sequence")
            if prior is not None:
                if not all(all(p) for p in (*prior,*result)):
                    raise ValueError("impossible second request")
                result = (result[0],*(union(a,b) for a,b in
                                        zip(prior[1:],result[1:],strict=True)))
                double = True
            prior = result
            yield result
