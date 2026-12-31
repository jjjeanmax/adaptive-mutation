"""Evaluate the frozen first-second incident forecasts on customer grades."""
from collections import Counter, defaultdict
import numpy as np
import polars as pl
from phase_case_profile import LABELS, METHODS

KEY = ["OrgId", "IncidentId"]


def require(test, label):
    if not test:
        raise ValueError(label)


def vector(x):
    return [float(v) for v in x]


def score(y, p, inverse, detail):
    h = p.argmax(axis=1)
    cm = np.bincount(y * 3 + h, minlength=9).reshape(3, 3)
    tp = cm.diagonal()
    row, col = cm.sum(axis=1), cm.sum(axis=0)
    # A missing class has precision/recall/F1 zero, not a dropped term.
    bs = ((p-np.eye(3)[y])**2).sum(axis=1)
    org_brier = np.bincount(inverse, weights=bs) / np.bincount(inverse)
    z = p[:, 0]
    truth = (y == 0).astype(float)
    bucket = np.minimum((10*z).astype(int), 9)
    sizes = np.bincount(bucket, minlength=10)
    calls = np.bincount(bucket, weights=z, minlength=10)
    actual = np.bincount(bucket, weights=truth, minlength=10)
    # Columns: confirm TP, undecided, exclude TP.
    choice = np.where(z >= .95, 0, np.where(z <= .05, 2, 1))
    conf = np.bincount(y*3 + choice, minlength=9).reshape(3, 3)
    correct = conf[[0,1,2], [0,2,2]]
    errors = conf[[0,1,2], [2,0,0]]
    out = dict(brier3=float(bs.mean()), org_brier3=float(org_brier.mean()),
               brier_tp=float(np.square(z-truth).mean()),
               ece_tp=float(np.abs(calls-actual).sum()/len(y)),
               forced_right=int(tp.sum()), confusion=cm.tolist(),
               precision=vector(tp/np.maximum(col,1)), recall=vector(tp/np.maximum(row,1)),
               macro_f1=float((2*tp / np.maximum(row+col,1)).mean()),
               confident=conf.tolist(), correct_confident=vector(correct/np.maximum(row,1)),
               wrong_confident=vector(errors/np.maximum(row,1)),
               passes=bool(np.all((row > 0) & (5*correct >= 4*row) & (20*errors <= row))))
    if detail:
        out["tp_calibration"] = [[int(n), float(s/n), int(a)] if n else [0,None,0]
                                 for n, s, a in zip(sizes, calls, actual, strict=True)]
    return out, org_brier


def paired_interval(diff):
    rng = np.random.default_rng(393)
    values = np.empty(2000)
    for i in range(0,2000,100):
        indices = rng.integers(0, len(diff), size=(100,len(diff)))
        values[i:i+100] = diff[indices].mean(axis=1)
    return vector(np.quantile(values,[.025,.975]))


def report(labels, probs, org, detail=False):
    if len(labels) == 0:
        return {"n": 0}
    keys, inverse = np.unique(org, return_inverse=True)
    stats, by_org = {}, {}
    for j, name in enumerate(METHODS):
        stats[name], by_org[name] = score(labels, probs[:,j], inverse, detail)
    diff = by_org["full"] - by_org["pair"]
    result = dict(n=len(labels), organizations=len(keys),
                  grades=np.bincount(labels, minlength=3).tolist(),
                  scores=stats, change_equal_weight=float(np.mean(diff)),
                  org_won_tied_lost=[int(np.sum(diff < -1e-12)), int(np.sum(np.abs(diff) <= 1e-12)),
                                    int(np.sum(diff > 1e-12))])
    if detail:
        limits = paired_interval(diff)
        result["org_ci"] = limits
        result["keep_for_comparison"] = bool(
            limits[1] < 0 and all(stats["full"][k] <= stats["pair"][k]
                                  for k in ("brier3", "ece_tp")))
    return result


def ambiguity(signs, y, org, subset):
    result = {}
    for group in ("pair", "full", "org_pair", "org_full"):
        counts = defaultdict(Counter)
        for i in np.flatnonzero(subset & ((y == 0) | (y == 1))):
            a = signs[i]
            if a is None or not a.category or not a.detector:
                continue
            key = (a.category, a.detector)
            if group.endswith("full"):
                key += (a.profile,)
            if group.startswith("org"):
                key += (int(org[i]),)
            counts[key][int(y[i])] += 1
        result[group] = dict(groups=len(counts),
                             mixed=sum(len(v)==2 for v in counts.values()),
                             disjoint_pairs=sum(min(v[0],v[1]) for v in counts.values()),
                             counts=[sum(v[c] for v in counts.values()) for c in (0,1)])
    return result


def evaluate(meta, signs, x, labels):
    labeled = meta.join(labels, on=KEY, how="left").sort(KEY)
    require(meta.select(KEY).equals(labeled.select(KEY)), "misaligned labels")
    y = np.array([LABELS.index(g) if g else -1 for g in labeled["grade"]])
    ok = y >= 0
    org = labeled["OrgId"].to_numpy()
    held = labeled["held"].to_numpy()
    shared = labeled["shared"].to_numpy()
    seen = labeled["seen"].to_numpy()
    overlap = labeled["overlap"].to_numpy()
    ties = labeled["first_alerts"].to_numpy() > 1
    conflicts = labeled["versions"].to_numpy() > 1
    partial = labeled["has_blank"].to_numpy() & ok
    require(not (held & (seen|overlap)).any() and len(y) == len(x) == len(signs), "overlap")
    groups = {"held":held, "known":~held & seen & ~overlap, "other_new":~held & ~seen & ~overlap,
              "rest":~held & ~overlap, "held_single":held & (labeled["alerts"].to_numpy()==1),
              "held_no_shared":held & ~shared, "held_ties":held & ties, "held_no_ties":held & ~ties}
    result = {"classes":list(LABELS), "confident_columns":["TP","unknown","not TP"],
              "tp_calibration_columns":["n","mean_forecast","observed_tp"],
              "ambiguity":ambiguity(signs, y, org, held)}
    for k, condition in groups.items():
        subset = condition & ok
        values = report(y[subset], x[subset], org[subset], k=="held")
        values.update(total=int(condition.sum()), no_unique_grade=int((condition & ~ok).sum()),
                      contradictory=int((condition & conflicts).sum()),
                      known_with_some_missing=int((partial & condition).sum()))
        result[k] = values
    return result
