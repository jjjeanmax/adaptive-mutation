"""Retrospective GUIDE experiment. Only aggregate outputs are persisted."""
from collections import Counter, defaultdict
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


from phase_case_links import PastLinks
from itertools import groupby

NAMES = ("full", "seen", "direct", "mediated", "loss", "delay")
FULL = METHODS.index("full")
SEAL = "seal400.json"
SCORED = "results400.json"
COLUMNS = dict(User="AccountObjectId", Machine="DeviceId", MailMessage="NetworkMessageId",
               File="Sha256", Ip="IpAddress", Url="Url")
AK = ["OrgId","AlertId"]
FIELDS = list(COLUMNS.values())


def placeholders(df):
    ignored = []
    for kind, field in COLUMNS.items():
        applicable = [kind] + (["Process"] if kind=="File" else [])
        other = df.filter(~pl.col("EntityType").is_in(applicable) & pl.col(field).is_not_null())
        dummy = (other.group_by(field).agg(pl.col("OrgId").n_unique().alias("tenants"))
                 .filter(pl.col("tenants")>=2).get_column(field).to_list())
        ignored.append(dummy)
    return ignored


def observations(df, dummy, stress):
    grouped, meta, _, audit = first(df.select(SOURCE))
    # Work on an alert stream independent of the case map. Deduplicate alert
    # ids shared by different cases for *history only*, never for predictions.
    events = df.drop_nulls(SOURCE[:4]).with_columns(
        pl.col("Timestamp").str.slice(0,19).str.strptime(
            pl.Datetime,"%Y-%m-%dT%H:%M:%S").dt.epoch("s").alias("sec"))
    require(audit["multi_time"]==0 and events.height==df.height,"one second per alert")
    cols = []
    for i, (kind,field) in enumerate(COLUMNS.items()):
        valid = ((pl.col("EntityType")==kind) & pl.col(field).is_not_null()
                 & ~pl.col(field).is_in(dummy[i]))
        cols.append(pl.col(field).filter(valid).cast(pl.Int64).unique().alias(field))
    rows = (events.group_by(AK+["sec"]).agg(*cols)
            .select(["OrgId","sec","AlertId",*FIELDS]).sort(["OrgId","sec","AlertId"]))
    require(rows.height==audit['alerts'],"ambiguous alert time")
    # Each alert enters history once. Evaluation without any case sharing
    # alert IDs is a sensitivity analysis, never an input to predictions.
    look = defaultdict(list)
    for i,(org,_,alert) in enumerate(grouped.select(KEY+["AlertId"]).iter_rows()):
        look[org,alert].append(i)
    data = [False]*grouped.height
    for org, orgrows in groupby(rows.iter_rows(),key=lambda r:r[0]):
        histories = [PastLinks()]
        if stress:
            histories.extend([PastLinks(omit_period=5),PastLinks(lag=86400)])
        for stamp, bundle in groupby(orgrows,key=lambda r:r[1]):
            batch = list(bundle)
            nodes = [[(j,x) for j,values in enumerate(row[3:]) for x in values] for row in batch]
            current = zip(*(m.observe(stamp,nodes) for m in histories),strict=True)
            for raw, features in zip(batch,current,strict=True):
                key = org,raw[2]
                for i in look.get(key,()):
                    require(data[i] is False,"duplicate")
                    data[i] = features
    require(all(v is not False for v in data),"unmatched first alert")
    return grouped, meta.sort(KEY), audit, data


def inputs(states, grouped, meta):
    cols = KEY + ["first_alerts", "shared"] + (["grade"] if "grade" in meta.columns else [])
    cursor = 0
    for (key, bundle), row in zip(cases(grouped), meta.select(cols).iter_rows(), strict=True):
        require(key == row[:2] and len(bundle)==row[2], "case alignment")
        batch = tuple((a,states[cursor+i]) for i,a in enumerate(bundle))
        cursor += len(batch)
        yield row, batch
    require(cursor==len(states), "state overflow")


def interval_keys(alert, state):
    full = alert.keys()[3]
    if state is None or full is None:
        return None
    return (full, state.seen), (full, *state[:2], state.mediated>=0), ((full, *state) if state.mediated>=0 else None)


class Model:
    def __init__(self):
        self.base = ProfileFit()
        self.layers = [{}, {}, {}]

    def fit(self, batch, grade):
        self.base.add([a for a, _ in batch], grade)
        weight = 1.0 / len(batch)
        for a, state in batch:
            keys = interval_keys(a, state[0])
            if keys is None:
                continue
            for counts, key in zip(self.layers, keys, strict=True):
                if key is not None:
                    counts.setdefault(key, [0.0]*3)[LABELS.index(grade)] += weight

    def freeze(self):
        self.base = self.base.freeze()

    def predict(self, batch, audit):
        outputs = []
        for a, state in batch:
            base = self.base.predict_alert(a)[FULL]
            row = [base]
            for i, current in enumerate(state):
                keys = interval_keys(a, current)
                if i==0:
                    audit["missing_context"] += int(keys is None)
                    audit["eligible"] += int(current is not None and current.mediated >= 0)
                    audit["indirect"] += int(current is not None and current.mediated > 0)
                    audit["ever_seen"] += int(current is not None and current.seen>0)
                value = base
                for j in range(3):
                    counts = self.layers[j].get(keys[j]) if keys else None
                    if counts:
                        value = tuple((n + 20*p)/(20+fsum(counts))
                                      for p,n in zip(value,counts,strict=True))
                    if i==0:
                        audit[NAMES[j+1]+"_support"] += int(bool(counts))
                        row.append(value)
                if i:
                    row.append(value)
            outputs.append(row)
        return [tuple(fsum(v)/len(outputs) for v in zip(*layer, strict=True))
                for layer in zip(*outputs, strict=True)]


def collect(archive):
    train = table(archive, "train", SOURCE + list(COLUMNS.values()) + [GRADE]).filter(pl.col("OrgId") % 5 != 0)
    grouped, meta, training, history = observations(train, dummy := placeholders(train), False)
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
    test = table(archive, "test", SOURCE + list(COLUMNS.values())).filter(pl.col("OrgId") % 5 == 0)
    grouped, meta, held, history = observations(test, dummy, True)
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
    stats = dict(ignored_counts=list(map(len,dummy)),train=training, held=held, fitted=fitted,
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
                    state = signal[max(0,j-3)]
                    if state is None:
                        key += (None,)
                    elif j==1:
                        key += (state.seen,)
                    elif j==2:
                        key += (state.seen,state.direct,state.mediated>=0)
                    else:
                        key += tuple(state)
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
    for newer, base in ((1, 0), (2, 0), (2, 1), (3, 0), (3, 2), (4, 0), (4, 3), (5, 0), (5, 3)):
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
    for index,name in ((3,'mediated'),(4,'loss'),(5,'delay')):
        require(0<=index<len(NAMES) and name == NAMES[index], "method order")
    out['matched'] = matches(signs,x[0],y,org,clean)
    return dict(ambiguity=groups, **out)


def matches(signs,x,y,org,clean):
    # Descriptive matching, never used to fit, tune or select a threshold.
    partitions=defaultdict(list)
    for i, (full,states) in enumerate(signs):
        if not clean[i] or y[i]>1:
            continue
        c = states[0]
        if c and c.mediated>=0:
            partitions[(int(org[i]),full,c.seen,c.direct)].append(i)
    counts=Counter()
    for group in partitions.values():
        pos=[i for i in group if y[i]==0]
        neg=[i for i in group if y[i]==1]
        if not pos or not neg:
            continue
        counts['groups']+=1
        counts['pairs']+=min(len(pos),len(neg))
        # Compare all cross-label pairs, with dependence reported.
        ranked=Counter((int(y[i]),x[i,3,0]) for i in group)
        for (c,a),n in ranked.items():
            if c==0:
                for (d,b),m in ranked.items():
                    if d==1:
                        counts['all']+=n*m
                        counts['correct' if a>b else 'reverse' if b>a else 'tie']+=n*m
    return dict(counts)


def main(verify):
    if not verify:
        require(not any((HERE / p).exists() for p in (SEAL, SCORED)), "refuse overwrite")
    for p in ("PLAN400.md", "capture400.py", "capture393d.py", "score393d.py",
              "sealed208.json", "limit393d.py", "results393d.json",
              "../../experiments/article2-attack-state-lab-v02/phase_case_profile.py",
              "../../experiments/article2-attack-state-lab-v02/phase_case_links.py"):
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
