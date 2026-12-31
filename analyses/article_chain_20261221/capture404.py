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
from capture393d import (GRADE, KEY, LABELS, SOURCE,
                         cases, fetch, first, git, grades, np, pl, require, save, table)
from limit393d import bounds
from score393d import paired_interval, score


from phase_case_context404 import Earlier, ContextFit, other_detectors, width
from itertools import groupby

NAMES = ("full", "detector", "width", "context", "loss", "delay")
SEAL = "seal404.json"
SCORED = "results404.json"
AK = ["OrgId","AlertId"]


def observations(df, stress):
    grouped, meta, _, audit = first(df.select(SOURCE))
    events = (df.select(*AK, pl.col("Timestamp").str.slice(0,19).str.strptime(
        pl.Datetime,"%Y-%m-%dT%H:%M:%S").dt.epoch("s").alias("sec"), "DetectorId")
        .unique().sort(["OrgId","sec","AlertId"]))
    require(events.height==audit['alerts'] and audit['multi_time']==0 and
            audit['missing_key_or_stamp']==0 and not events["DetectorId"].null_count(),
            "need one time and detector per alert")
    positions = defaultdict(list)
    for i, key in enumerate(grouped.select(AK).iter_rows()):
        positions[key].append(i)
    data = [None]*grouped.height
    for org, orgrows in groupby(events.iter_rows(), key=lambda r:r[0]):
        histories = [Earlier()]
        if stress:
            histories.extend([Earlier(omit_period=5),Earlier(lag=86400)])
        for stamp, bundle in groupby(orgrows,key=lambda r:r[2]):
            batch = list(bundle)
            detectors = {row[3] for row in batch}
            past = [v.before(stamp,detectors) for v in histories]
            for _,alert,_,current in batch:
                for i in positions.get((org,alert),()):
                    require(data[i] is None,"duplicate")
                    data[i] = tuple(other_detectors(h,current) for h in past)
    require(all(v is not None for v in data),"unmatched first alert")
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


def collect(archive):
    train = table(archive, "train", SOURCE + [GRADE]).filter(pl.col("OrgId") % 5 != 0)
    grouped, meta, training, history = observations(train, False)
    meta = meta.join(grades(train), on=KEY).sort(KEY)
    train_orgs = set(meta["OrgId"])
    del train
    gc.collect()
    models = [ContextFit(), ContextFit()]
    fitted = [0, 0]
    for row, batch in inputs(history, grouped, meta):
        if not row[4]:
            continue
        data = [(a, v[0]) for a,v in batch]
        for j in range(2):
            if j and row[3]:
                continue
            models[j].add(data, row[4])
            fitted[j] += 1
    models = [m.freeze() for m in models]
    del grouped, meta, history
    gc.collect()
    print("labeled training cases", fitted, flush=True)
    test = table(archive, "test", SOURCE).filter(pl.col("OrgId") % 5 == 0)
    grouped, meta, held, history = observations(test, True)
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
            det, full, breadth, contextual = model.predict(a,state[0])
            stress = [model.predict(a,s)[3] for s in state[1:]]
            x[j, i] = (full,det,breadth,contextual,*stress)
            key = (a.keys()[3],width(state[0]))
            audit[j]['width_supported'] += int(key in model.widths)
            audit[j]['history'] += int(bool(state[0]))
            audit[j]['loss_changed'] += int(state[1]!=state[0])
            audit[j]['delay_changed'] += int(state[2]!=state[0])
            audit[j]['context_supported'] += int(any((key,v) in model.sources for v in state[0]))
    require(np.isfinite(x).all() and (x >= 0).all() and
            np.allclose(x.sum(axis=3), 1.0, atol=1e-12, rtol=0), "probabilities")
    stats = dict(train=training, held=held, fitted=fitted,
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
                if j==0:
                    key = (full,)
                elif j==1:
                    key = (full[1],)
                elif j==2:
                    key = (full,width(signal[0]))
                else:
                    key = (full,signal[j-3])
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
    for index,name in ((3,'context'),(4,'loss'),(5,'delay')):
        require(0<=index<len(NAMES) and name == NAMES[index], "method order")
    out['matched'] = matches(signs,x[0],y,org,clean)
    out['matched_all'] = matches(signs,x[0],y,org,np.ones_like(clean))
    return dict(ambiguity=groups, **out)


def matches(signs,x,y,org,clean):
    # Descriptive matching, never used to fit, tune or select a threshold.
    partitions=defaultdict(list)
    for i, (full,states) in enumerate(signs):
        if not clean[i] or y[i]>1:
            continue
        c = states[0]
        partitions[(int(org[i]),full,width(c))].append(i)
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
    for p in ("PLAN404.md", "capture404.py", "capture393d.py", "score393d.py",
              "sealed208.json", "limit393d.py", "results393d.json",
              "../../experiments/article2-attack-state-lab-v02/phase_case_profile.py",
              "../../experiments/article2-attack-state-lab-v02/phase_case_context404.py"):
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
