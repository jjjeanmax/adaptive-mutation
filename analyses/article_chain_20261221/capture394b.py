"""Retrospective GUIDE experiment. Only aggregate outputs are persisted."""
from collections import Counter, defaultdict
from datetime import datetime
import gc
from hashlib import sha256
import json
from math import fsum
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture393d import (GRADE, KEY, LABELS, METHODS, SOURCE, ProfileFit,
                         cases, fetch, first, git, grades, np, pl, require, save, table)
from limit393d import bounds
from score393d import paired_interval, score


NAMES = ("full", "breadth", "burst")
FULL = METHODS.index("full")
SEAL = "seal394b.json"
SCORED = "results394b.json"
EPOCH = datetime(1970, 1, 1)


def to_hour(t):
    return int((datetime.fromisoformat(t[:13]) - EPOCH).total_seconds() // 3600)


class History:
    """One vote per organization, detector, category and completed UTC hour."""
    def __init__(self, start):
        self.start = start
        self.by_pair = defaultdict(dict)

    def add(self, org, category, detector, hour):
        if category and detector:
            events = self.by_pair[category, detector]
            events.setdefault(hour, set()).add(org)

    def counts(self, org, category, detector, hour):
        if not (category and detector) or hour < self.start + 25:
            return None
        series = self.by_pair.get((category, detector), {})
        now = series.get(hour-1, ())
        x = len(now) - (org in now)
        previous = 0
        for t in range(hour-25, hour-1):
            members = series.get(t, ())
            previous += len(members) - (org in members)
        return x, previous

    def lookup(self, org, alert, hour, verify=False):
        result = self.counts(org, alert.category, alert.detector, hour)
        if result is None:
            return None
        x, previous = result
        if verify:
            events = self.by_pair.get((alert.category, alert.detector), {})
            now = set()
            past = set()
            for t, members in events.items():
                if hour - 1 == t:
                    now.update(members)
                elif hour-25 <= t < hour-1:
                    past.update((t, member) for member in members if member != org)
            require((len(now-{org}), len(past)) == result, "history reconstruction")
        return min(x.bit_length(), 4), x >= 2 and 24*(x+1) >= 2*(previous+24)


def training_history(df):
    # This projection has neither final grades nor assigned incident identifiers.
    keep = ["OrgId", "AlertId", "Timestamp", "Category", "DetectorId"]
    source = df.select(keep).drop_nulls()
    earliest = source["Timestamp"].min()
    h = to_hour(earliest)
    h += datetime.fromisoformat(earliest.rstrip("Z")) > datetime.fromisoformat(earliest[:13])
    history = History(h)
    unique = (source.select("OrgId", "Category", "DetectorId",
                            pl.col("Timestamp").str.slice(0, 13).alias("hour"))
              .unique())
    for org, cat, det, timestamp in unique.iter_rows():
        history.add(org, cat, det, to_hour(timestamp))
    return history, dict(source_rows=source.height, votes=unique.height, pairs=len(history.by_pair))


def observations(df):
    grouped, meta, _, audit = first(df.select(SOURCE))
    hours = (df.select(*KEY, pl.col("Timestamp").str.slice(0, 13).alias("h"))
             .group_by(KEY).agg(pl.col("h").min()))
    return grouped, meta.join(hours, on=KEY).sort(KEY), audit


def inputs(history, grouped, meta):
    cols = KEY + ["h", "shared"] + (["grade"] if "grade" in meta.columns else [])
    for i, ((key, bundle), row) in enumerate(zip(
            cases(grouped), meta.select(cols).iter_rows(), strict=True)):
        require(key == row[:2], "case alignment")
        hour = to_hour(row[2])
        signals = tuple((a, history.lookup(key[0], a, hour, verify=i % 1024 == 0))
                        for a in bundle)
        yield row, signals


def interval_keys(alert, state):
    full = alert.keys()[3]
    if state is None or full is None:
        return None
    return (full, state[0]), (full, *state)


class Model:
    def __init__(self):
        self.base = ProfileFit()
        self.layers = [{}, {}]

    def fit(self, batch, grade):
        self.base.add([a for a, _ in batch], grade)
        weight = 1.0 / len(batch)
        for a, state in batch:
            keys = interval_keys(a, state)
            if keys is None:
                continue
            for counts, key in zip(self.layers, keys, strict=True):
                counts.setdefault(key, [0.0]*3)[LABELS.index(grade)] += weight

    def freeze(self):
        self.base = self.base.freeze()

    def predict(self, batch, audit):
        outputs = []
        for a, state in batch:
            base = self.base.predict_alert(a)[FULL]
            row = [base, base, base]
            keys = interval_keys(a, state)
            if keys is None:
                audit["no_context"] += 1
            else:
                audit["eligible"] += 1
                audit["burst"] += int(state[1])
                audit["breadth_" + str(state[0])] += 1
                for j, k in enumerate(keys, 1):
                    counts = self.layers[j-1].get(k)
                    if counts is None:
                        continue
                    audit[NAMES[j]+"_support"] += 1
                    row[j] = tuple((n + 20*p)/(20+fsum(counts))
                                   for p, n in zip(base, counts, strict=True))
            outputs.append(row)
        return [tuple(fsum(v)/len(outputs) for v in zip(*layer, strict=True))
                for layer in zip(*outputs, strict=True)]


def collect(archive):
    train = table(archive, "train", SOURCE + [GRADE]).filter(pl.col("OrgId") % 5 != 0)
    history, source = training_history(train.select(SOURCE))
    grouped, meta, training = observations(train)
    meta = meta.join(grades(train), on=KEY).sort(KEY)
    train_orgs = set(meta["OrgId"])
    del train
    gc.collect()
    models = [Model(), Model()]
    fitted = [0, 0]
    for row, batch in inputs(history, grouped, meta):
        if not row[4]:
            continue
        models[0].fit(batch, row[4])
        fitted[0] += 1
        if not row[3]:
            models[1].fit(batch, row[4])
            fitted[1] += 1
    for model in models:
        model.freeze()
    del grouped, meta
    gc.collect()
    print("labeled training cases", fitted, flush=True)
    test = table(archive, "test", SOURCE).filter(pl.col("OrgId") % 5 == 0)
    grouped, meta, held = observations(test)
    require(not train_orgs.intersection(meta["OrgId"]), "shared organization")
    require(held["first_ties"] == 0 and meta.height == 46650 and held["organizations"] == 889,
            "changed first-second sample")
    del test
    gc.collect()
    x = np.empty((len(models), meta.height, len(NAMES), 3), dtype="<f8")
    signs = []
    audit = [Counter(), Counter()]
    for i, (_, batch) in enumerate(inputs(history, grouped, meta)):
        require(len(batch) == 1, "unexpected tie on held organizations")
        a, state = batch[0]
        require(a.category and a.detector and a.profile, "missing base signature")
        signs.append(((a.category, a.detector, a.profile), state))
        for j, model in enumerate(models):
            x[j, i] = model.predict(batch, audit[j])
    require(np.isfinite(x).all() and (x >= 0).all() and
            np.allclose(x.sum(axis=3), 1.0, atol=1e-12, rtol=0), "probabilities")
    stats = dict(train=training, held=held, fitted=fitted, history=source,
                 supports=dict(all=audit[0], without_shared=audit[1]))
    return meta, signs, x, stats


def proof(meta, signs, x, stats):
    d = sha256()
    for sign in signs:
        d.update(json.dumps(sign, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n")
    return dict(classes=list(LABELS), methods=list(NAMES), inputs=stats,
                keys=sha256(meta.select(KEY).to_numpy().astype("<i8").tobytes()).hexdigest(),
                signatures=d.hexdigest(), forecasts=sha256(x.tobytes()).hexdigest())


def ambiguity(indices, signs, y, org):
    rows = {}
    t, b = [int((y[indices] == c).sum()) for c in (0, 1)]
    for within in (False, True):
        for j, name in enumerate(NAMES):
            counts = defaultdict(lambda: [0, 0])
            for i in indices:
                c = y[i]
                if c > 1:
                    continue
                full, signal = signs[i]
                key = (full,)
                if j:
                    key += (None if signal is None else signal[:j],)
                if within:
                    key += (int(org[i]),)
                counts[key][int(c)] += 1
            m = sum(min(v) for v in counts.values())
            rows[("org_" if within else "") + name] = dict(
                groups=len(counts), mixed=sum(all(v) for v in counts.values()),
                counts=[t, b], disjoint_pairs=m, bound=bounds(t, b, m))
    return rows


def metrics(subset, x, y, org):
    truth = y[subset]
    organizations, inverse = np.unique(org[subset], return_inverse=True)
    stats, scores, diffs = {}, {}, {}
    for j, name in enumerate(NAMES):
        stats[name], scores[name] = score(truth, x[subset, j], inverse, True)
    for newer, base in ((1, 0), (2, 0), (2, 1)):
        a, b = NAMES[newer], NAMES[base]
        delta = scores[a]-scores[b]
        interval = paired_interval(delta)
        diffs[a+"-"+b] = dict(
            mean=float(delta.mean()), ci=interval,
            won_tied_lost=[int(np.sum(delta < -1e-12)), int(np.sum(np.abs(delta) <= 1e-12)),
                           int(np.sum(delta > 1e-12))],
            meets=bool(interval[1] < 0 and all(stats[a][k] <= stats[b][k]
                                                for k in ("brier3", "ece_tp"))))
    return dict(n=len(truth), organizations=len(organizations),
                grades=np.bincount(truth, minlength=3).tolist(),
                scores=stats, diffs=diffs)


def evaluate(meta, signs, x, labels):
    labeled = meta.join(labels, on=KEY, how="left").sort(KEY)
    require(meta.select(KEY).equals(labeled.select(KEY)), "label order")
    y = np.array([LABELS.index(g) for g in labeled["grade"]])
    org = labeled["OrgId"].to_numpy()
    single = labeled["alerts"].to_numpy() == 1
    clean = ~labeled["shared"].to_numpy()
    subsets = dict(held=np.arange(len(y)), held_no_shared=np.flatnonzero(clean),
                   held_single=np.flatnonzero(single))
    # Count indistinguishable pairs first. This cannot affect frozen probabilities.
    groups = {k: ambiguity(v, signs, y, org) for k, v in subsets.items()}
    old = json.loads(git("show", "HEAD:./results393d.json"))
    for name in ("full", "org_full"):
        require({k: groups["held"][name][k] for k in old["ambiguity"][name]} ==
                old["ambiguity"][name], "393D pairs")
    print("TP/BP pairs", [groups["held"][n]["disjoint_pairs"] for n in NAMES], flush=True)
    out = {k: metrics(v, x[0], y, org) for k, v in subsets.items()}
    for key in subsets:
        ref = old[key]["scores"]["full"]
        actual = out[key]["scores"]["full"]
        for field in ref:
            if field == "tp_calibration":
                require(actual[field] == ref[field], "393D calibration")
            else:
                require(np.allclose(actual[field], ref[field], atol=1e-12, rtol=0),
                        ("393D full mismatch", key, field))
    out["clean_fit_clean_test"] = metrics(subsets["held_no_shared"], x[1], y, org)
    return dict(ambiguity=groups, **out)


def main(verify):
    if not verify:
        require(not any((HERE / p).exists() for p in (SEAL, SCORED)), "refuse overwrite")
    for p in ("PLAN394B.md", "capture394b.py", "check394b.py", "capture393d.py", "score393d.py",
              "sealed208.json", "limit393d.py", "results393d.json",
              "../../experiments/article2-attack-state-lab-v02/phase_case_profile.py"):
        f = HERE / p
        name = f.resolve().relative_to(HERE.parents[1]).as_posix()
        require(f.read_bytes().replace(b"\r\n", b"\n") == git("show", "HEAD:"+name), p)
    with fetch() as archive:
        meta, signs, x, stats = collect(archive)
        payload = proof(meta, signs, x, stats)
        if not verify:
            save(SEAL, dict(program=git("rev-parse", "HEAD").decode().strip(), **payload))
            print("sealed", stats["held"], flush=True)
            for _ in range(1200):
                result = subprocess.run(["git", "show", "HEAD:./"+SEAL],
                                        cwd=HERE, capture_output=True)
                if result.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise TimeoutError("prediction seal not committed")
        recorded = json.loads(git("show", "HEAD:./"+SEAL))
        require(all(recorded[k] == v for k, v in json.loads(json.dumps(payload)).items()),
                "seal mismatch")
        labels = grades(table(archive, "test", KEY+[GRADE]).filter(pl.col("OrgId") % 5 == 0))
        outcome = evaluate(meta, signs, x, labels)
        require(proof(meta, signs, x, stats) == payload, "changed predictions")
        if verify:
            require(json.loads(git("show", "HEAD:./"+SCORED)) == outcome, "score mismatch")
        else:
            save(SCORED, outcome)
        print("verified" if verify else "scored", outcome["held"]["n"])


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"], ["--verify"]), "--collect or --verify")
    main(sys.argv[1:] == ["--verify"])
