"""Retrospective GUIDE experiment, using RAM only. No raw case export."""
from collections import Counter
import gc
from hashlib import sha256
import io
from itertools import groupby
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import urlopen
import zipfile

os.environ.setdefault("POLARS_MAX_THREADS", "3")
import numpy as np
import polars as pl

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from phase_case_profile import Alert, ProfileFit, METHODS, LABELS

URL = ("https://www.kaggle.com/api/v1/datasets/download/microsoft/"
       "microsoft-security-incident-prediction?datasetVersionNumber=2")
KEY = ["OrgId", "IncidentId"]
ALERT = [*KEY, "AlertId"]
AKEY = ["OrgId", "AlertId"]
FEATURES = ["Category", "DetectorId", "EntityType", "EvidenceRole"]
SOURCE = ALERT + ["Timestamp", *FEATURES]
GRADE = "IncidentGrade"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pinned():
    return json.loads((HERE / "sealed208.json").read_text("utf-8"))


def fetch():
    with urlopen(URL, timeout=100) as response:
        raw = response.read(538287657)
    require(len(raw) == 538287656, "archive size")
    return zipfile.ZipFile(io.BytesIO(raw))


def table(archive, part, columns):
    info = pinned()
    data = archive.read(f"GUIDE_{part.title()}.csv")
    require(sha256(data).hexdigest() == info[part+"_sha256"], "changed CSV")
    df = pl.read_csv(data, columns=columns, infer_schema=False,
                     low_memory=True, rechunk=False, n_threads=3)
    del data
    require(df.height == info[{"train": "holdout", "test": "reference"}[part]]["rows"],
            "row count")
    return df.with_columns(pl.col([k for k in ALERT if k in columns]).cast(pl.Int64))


def grades(df):
    valid = df.filter(pl.all_horizontal(pl.col(KEY).is_not_null()))
    require(set(valid[GRADE].drop_nulls().unique()).issubset(LABELS), "unknown grade")
    return (valid.group_by(KEY)
            .agg(pl.col(GRADE).drop_nulls().n_unique().alias("versions"),
                 pl.col(GRADE).drop_nulls().first().alias("sole"),
                 pl.col(GRADE).is_null().any().alias("has_blank"))
            .with_columns(pl.when(pl.col("versions") == 1)
                          .then(pl.col("sole")).otherwise(None).alias("grade"))
            .drop("sole"))


def first(df):
    clean = df.drop_nulls(SOURCE[:4])
    require(clean["Timestamp"].str.contains(
        r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$").all(), "time format")
    clean = clean.with_columns(pl.col("Timestamp").str.slice(0, 19).alias("sec"))
    orgalert = (clean.group_by(AKEY)
                .agg(pl.col("IncidentId").n_unique().alias("cases"),
                     pl.col("sec").n_unique().alias("seconds")))
    aliases = orgalert.filter(pl.col("cases") > 1).select(AKEY)
    joined = clean.select(ALERT).unique()
    repeated = joined.join(aliases, on=AKEY, how="semi").select(KEY).unique()
    counts = joined.group_by(KEY).len("alerts")
    prefix = clean.filter(pl.col("sec") == pl.col("sec").min().over(KEY))
    # No last-seen timestamps, event or case sizes in the features.
    def unique(field):
        col = pl.col(field)
        return pl.when((col.n_unique() == 1) & col.is_not_null().all()).then(
            col.first()).otherwise(None).alias(field)

    grouped = (prefix.group_by(ALERT)
               .agg(unique("Category"), unique("DetectorId"),
                    pl.col("EntityType"), pl.col("EvidenceRole"))
               .sort(ALERT))
    meta = (grouped.group_by(KEY).len("first_alerts")
            .join(counts, on=KEY)
            .join(repeated.with_columns(shared=pl.lit(True)), on=KEY, how="left")
            .with_columns(pl.col("shared").fill_null(False)).sort(KEY))
    audit = dict(rows=df.height, missing_key_or_stamp=df.height-clean.height,
                 organizations=meta["OrgId"].n_unique(), incidents=meta.height,
                 alerts=orgalert.height, first_rows=prefix.height, first_alerts=grouped.height,
                 first_ties=int((meta["first_alerts"] > 1).sum()),
                 multi_time=int((orgalert["seconds"] > 1).sum()),
                 multi_case=aliases.height, ambiguous_cases=repeated.height,
                 category_unknown=grouped["Category"].null_count(),
                 detector_unknown=grouped["DetectorId"].null_count(),
                 incomplete_profile_rows=prefix.filter(
                     pl.any_horizontal(pl.col(["EntityType", "EvidenceRole"]).is_null())).height)
    require(meta.height == df.select(KEY).unique().height, "unobservable incident")
    return grouped, meta, joined, audit


def cases(grouped):
    for key, items in groupby(grouped.iter_rows(), key=lambda row: row[:2]):
        bundle = []
        for _, _, _, category, detector, entity, role in items:
            p = tuple(sorted({(a, b) for a, b in zip(entity, role, strict=True) if a and b}))
            bundle.append(Alert(category, detector, p))
        yield key, bundle


def fit(train):
    eligible = train.filter(pl.col("OrgId") % 5 != 0)
    labels = grades(eligible)
    grouped, meta, links, audit = first(eligible.select(SOURCE))
    meta = meta.join(labels, on=KEY, how="left").sort(KEY)
    model = ProfileFit()
    totals = Counter()
    for (key, bundle), (org, case, grade) in zip(
            cases(grouped), meta.select(KEY+["grade"]).iter_rows(), strict=True):
        require((org, case) == key and org % 5, "train alignment")
        totals[grade or "unknown"] += 1
        if grade:
            model.add(bundle, grade)
    audit.update(labels=dict(totals), conflicts=int((labels["versions"] > 1).sum()),
                 blank_some=int((labels["has_blank"] & (labels["versions"] == 1)).sum()))
    model = model.freeze()
    return model, meta.select(KEY), links.select(AKEY).unique(), audit


def projected(meta, old_keys, old_alerts, current):
    overlaps = current.join(old_alerts, on=AKEY, how="semi")
    bad = pl.concat([overlaps.select(KEY), meta.join(old_keys, on=KEY, how="semi")
                     .select(KEY)]).unique()
    info = (meta.join(bad.with_columns(overlap=pl.lit(True)), on=KEY, how="left")
            .with_columns(pl.col("overlap").fill_null(False),
                          pl.col("OrgId").is_in(old_keys["OrgId"].unique().implode()).alias("seen"),
                          (pl.col("OrgId") % 5 == 0).alias("held")).sort(KEY))
    require(info.filter(pl.col("held") & (pl.col("overlap") | pl.col("seen"))).is_empty(),
            "holdout intersection")
    return info, dict(case_intersection=meta.join(old_keys, on=KEY, how="semi").height,
                      alert_intersection=overlaps.select(AKEY).unique().height,
                      excluded_cases=bad.height)


def forecast(archive):
    train = table(archive, "train", SOURCE + [GRADE])
    all_train = train.select(ALERT).unique()
    model, keys, alerts, stats = fit(train)
    del train
    gc.collect()
    print("fit", stats["incidents"], flush=True)
    test = table(archive, "test", SOURCE)
    grouped, meta, current, audit = first(test)
    all_conflicts = dict(
        cases=meta.join(all_train.select(KEY).unique(), on=KEY, how="semi").height,
        alerts=current.select(AKEY).unique().join(all_train.select(AKEY).unique(),
                                                 on=AKEY, how="semi").height)
    meta, comparison = projected(meta, keys, alerts, current)
    del test, current, all_train
    gc.collect()
    x = np.empty((meta.height, len(METHODS), 3), dtype="<f8")
    signs = []
    for pos, ((key, bundle), meta_key) in enumerate(zip(
            cases(grouped), meta.select(KEY).iter_rows(), strict=True)):
        require(key == meta_key, "test alignment")
        x[pos] = model.predict(bundle)
        signs.append(bundle[0] if len(bundle) == 1 else None)
    require(np.isfinite(x).all() and (x >= 0).all() and
            np.allclose(x.sum(axis=2), 1.0, atol=1e-12, rtol=0), "probabilities")
    require(np.array_equal(x[:, METHODS.index("pair")], x[:, METHODS.index("known_loss")]),
            "known loss")
    stat = dict(train=stats, test=audit, original_intersection=all_conflicts,
                evaluation_intersection=comparison)
    for name in ("held", "seen"):
        part = meta.filter(pl.col(name) & ~pl.col("overlap"))
        stat[name] = dict(n=part.height, organizations=part["OrgId"].n_unique(),
                          tied=int((part["first_alerts"] > 1).sum()),
                          single=int((part["alerts"] == 1).sum()), shared=int(part["shared"].sum()))
    return meta, signs, x, stat


def save(name, value):
    with (HERE/name).open("x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


def git(*args):
    return subprocess.check_output(["git", *args], cwd=HERE)


def proof(meta, x, stats):
    return dict(methods=METHODS, classes=LABELS, inputs=stats,
                identifiers=sha256(meta.select(KEY).to_numpy().astype("<i8")
                                   .tobytes()).hexdigest(),
                predictions=sha256(x.tobytes()).hexdigest())


def main(verify):
    from score393d import evaluate
    seal, scored = "seal393d.json", "results393d.json"
    if not verify:
        require(not any((HERE/p).exists() for p in (seal, scored)), "refuse overwrite")
    for p in ("PLAN393D.md", "capture393d.py", "score393d.py", "sealed208.json",
              "../../experiments/article2-attack-state-lab-v02/phase_case_profile.py"):
        f = HERE/p
        name = f.resolve().relative_to(HERE.parents[1]).as_posix()
        require(f.read_bytes().replace(b"\r\n", b"\n") == git("show", "HEAD:"+name), p)
    with fetch() as archive:
        meta, signs, x, stats = forecast(archive)
        payload = proof(meta, x, stats)
        if not verify:
            save(seal, dict(program=git("rev-parse","HEAD").decode().strip(), **payload))
            print("sealed", stats["held"], flush=True)
            for _ in range(1200):
                result = subprocess.run(["git","show","HEAD:./"+seal], cwd=HERE,
                                        capture_output=True)
                if result.returncode == 0:
                    break
                time.sleep(2)
            else:
                raise TimeoutError("prediction seal not committed")
        recorded = json.loads(git("show", "HEAD:./"+seal))
        require(all(recorded[k] == v for k, v in json.loads(json.dumps(payload)).items()),
                "prediction seal")
        labels = grades(table(archive, "test", KEY+[GRADE]))
        outcome = evaluate(meta, signs, x, labels)
        require(proof(meta, x, stats) == payload, "predictions changed")
        if verify:
            require(json.loads(git("show","HEAD:./"+scored)) == outcome, "score mismatch")
        else:
            save(scored, outcome)
        print("verified" if verify else "scored", outcome["held"]["n"])


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"], ["--verify"]), "specify --collect or --verify")
    main(sys.argv[1:] == ["--verify"])
