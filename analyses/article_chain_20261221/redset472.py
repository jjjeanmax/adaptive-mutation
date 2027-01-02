"""Reproduce the Redset cached-source comparison in PLAN472R.md, in memory."""
import argparse
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from urllib.request import urlopen

import numpy as np
import polars as pl


ROOT = "https://s3.amazonaws.com/redshift-downloads/redset"
TRIAL = (("serverless", 131), ("provisioned", 199))
CONTROL = (("serverless", 24), ("serverless", 53), ("serverless", 105),
           ("provisioned", 159), ("provisioned", 59), ("provisioned", 60))
ARRIVAL = ["instance_id", "database_id", "user_id", "arrival_timestamp"]
DURATIONS = ["compile_duration_ms", "queue_duration_ms", "execution_duration_ms"]
HISTORY = ["query_type", "was_aborted", *DURATIONS]
LABEL = ["query_id", "was_cached", "cache_source_query_id"]
ABSENT, TIE = -1, -2


def check(ok, label):
    if not ok:
        raise ValueError(label)


def candidates(requests, history, keys, delay_ms):
    """Last strictly available row. Suppress ties instead of using file order."""
    earlier = history.select(*keys, "at", "row").drop_nulls()
    earlier = earlier.with_columns(
        pl.when(pl.struct(*keys, "at").is_duplicated()).then(TIE)
        .otherwise(pl.col("row").cast(pl.Int64)).alias("candidate")
    ).drop("row").sort("at")
    lookup = requests.select(*keys, "row",
                             (pl.col("start") - 1000*delay_ms).alias("cutoff"))
    joined = lookup.drop_nulls().sort("cutoff").join_asof(
        earlier, left_on="cutoff", right_on="at", by=keys,
        allow_exact_matches=False, check_sortedness=False,
    )
    check(not joined.select((pl.col("at") >= pl.col("cutoff")).any()).item(),
          "noncausal candidate")
    out = np.full(requests.height, ABSENT, dtype="<i8")
    out[joined["row"].to_numpy()] = joined["candidate"].fill_null(ABSENT).to_numpy()
    return out


def predictions(inbound, journal):
    """Current fields come from inbound. Other fields only create past events."""
    stream = inbound.with_row_index("row").with_columns(
        pl.col("arrival_timestamp").dt.timestamp("us").alias("start"))
    ok = pl.all_horizontal([pl.col(k).is_finite() & (pl.col(k) >= 0)
                            for k in DURATIONS]).fill_null(False)
    selected = (pl.col("query_type") == "select") & (pl.col("was_aborted") == 0)
    duration = pl.sum_horizontal([pl.col(k).cast(pl.Float64) for k in DURATIONS])
    events = stream.hstack(journal).with_columns(
        pl.when(ok & selected).then(
            pl.col("start") + (duration * 1000).ceil().cast(pl.Int64, strict=False)
        ).alias("at"))
    db = ["instance_id", "database_id"]
    user = db + ["user_id"]
    result = {"last_user": candidates(stream, stream.rename({"start": "at"}), user, 0)}
    for label, keys in [("user", user), ("db", db)]:
        for delay in (0, 250):
            result[f"select_{label}_{delay}"] = candidates(stream, events, keys, delay)
    seal = sha256()
    for rule, array in sorted(result.items()):
        seal.update(rule.encode("ascii") + b"\0")
        seal.update(array.tobytes())
    counts = dict(missing_arrival_fields=inbound.height - inbound.drop_nulls().height,
                  unaborted_select=events.filter(selected).height,
                  bad_select_duration=events.filter(selected & ~ok).height)
    return result, seal.hexdigest(), events, counts


def count(mask):
    return int(np.count_nonzero(mask))


def outcomes(labels, events, choices, counts):
    """Open source references only after all choices have been fixed."""
    check(labels["was_cached"].is_in([0, 1]).fill_null(False).all(), "cache flag")
    ids = labels.select("query_id").with_row_index("row").drop_nulls()
    duplicated = ids["query_id"].is_duplicated()
    keys = ids.group_by("query_id").agg(pl.len().alias("copies"),
                                        pl.col("row").first().alias("link"))
    mapped = labels.select(pl.col("cache_source_query_id").cast(pl.Int64).alias("query_id"))
    mapped = mapped.join(keys, on="query_id", how="left", maintain_order="left")
    positive = labels["was_cached"].to_numpy() == 1
    empty = mapped["query_id"].is_null().to_numpy()
    copies = mapped["copies"].fill_null(0).to_numpy()
    unique = positive & (copies == 1)
    target = np.where(unique, mapped["link"].fill_null(0).to_numpy().astype("i8"), ABSENT)
    # Access the matching source attributes only for the unique positive subset.
    dest = np.flatnonzero(unique)
    src = target[dest]
    original = events[src]
    incoming = events[dest]
    user_known = (original["user_id"].is_not_null() & incoming["user_id"].is_not_null())
    user_diff = (original["user_id"] != incoming["user_id"]).fill_null(False)
    db_known = (original["database_id"].is_not_null() & incoming["database_id"].is_not_null())
    db_diff = (original["database_id"] != incoming["database_id"]).fill_null(False)
    other = np.zeros(len(target), dtype=bool)
    other[dest] = user_diff.to_numpy()
    before = original["start"] < incoming["start"]
    sel = original["query_type"] == "select"
    counts.update(
        n=len(target), cached=count(positive), uncached=count(~positive),
        missing_id=labels["query_id"].null_count(), duplicate_rows=duplicated.sum(),
        duplicate_ids=keys.filter(pl.col("copies") > 1).height,
        uncached_with_link=count(~positive & ~empty),
        missing_link=count(positive & empty),
        missing_source=count(positive & ~empty & (copies == 0)),
        ambiguous_source=count(positive & (copies > 1)), unique_source=count(unique),
        comparable_users=user_known.sum(), different_user=count(other),
        comparable_dbs=db_known.sum(), different_db=db_diff.sum(),
        earlier=before.sum(), source_select=sel.sum(), earlier_select=(before & sel).sum(),
        available_0=(original["at"] < incoming["start"]).sum(),
        available_250=(original["at"] + 250000 < incoming["start"]).sum(),
    )
    check(sum(counts[k] for k in ("missing_link", "missing_source", "ambiguous_source",
                                  "unique_source")) == counts["cached"], "source partition")
    check(counts["available_250"] <= counts["available_0"] <= counts["earlier_select"],
          "availability bounds")
    reference = choices["last_user"]
    ref_hit = unique & (reference == target)
    stats = {}
    for rule, prediction in choices.items():
        offered = prediction >= 0
        hit = unique & (prediction == target)
        row = dict(offered=count(offered), ties=count(prediction == TIE),
                   absent=count(prediction == ABSENT), correct=count(hit),
                   wrong_source=count(unique & offered & ~hit),
                   unresolved=count(positive & ~unique & offered),
                   missed=count(positive & ~offered), false_on_uncached=count(~positive & offered),
                   withheld_on_uncached=count(~positive & ~offered),
                   correct_other_user=count(hit & other),
                   gained=count(hit & ~ref_hit), lost=count(~hit & ref_hit),
                   added_false=count(~positive & offered & (reference < 0)),
                   removed_false=count(~positive & ~offered & (reference >= 0)))
        check(row["offered"] + row["ties"] + row["absent"] == counts["n"], rule)
        check(row["correct"] + row["wrong_source"] + row["unresolved"] +
              row["missed"] == counts["cached"], rule)
        check(row["false_on_uncached"] + row["withheld_on_uncached"] == counts["uncached"],
              rule)
        check(row["correct"] - count(ref_hit) == row["gained"] - row["lost"], rule)
        check(row["false_on_uncached"] - count(~positive & (reference >= 0)) ==
              row["added_false"] - row["removed_false"], rule)
        if "user" in rule:
            check(row["correct_other_user"] == 0, rule)
        if rule.startswith("select"):
            check(row["correct"] <= counts["available_" + rule.rsplit("_", 1)[1]], rule)
        stats[rule] = row
    return {"links": counts, "rules": stats}


def run(mode, part):
    spec = f"{mode}/parts/{part}.parquet"
    with urlopen(f"{ROOT}/{spec}", timeout=90) as fd:
        buf = fd.read()
        if fd.headers.get("Content-Length"):
            check(len(buf) == int(fd.headers["Content-Length"]), "incomplete download")
    sha = sha256(buf).hexdigest()
    frame = pl.read_parquet(BytesIO(buf), columns=ARRIVAL + HISTORY + LABEL)
    del buf
    check(frame.height > 0 and (frame["instance_id"] == part).fill_null(False).all(),
          "unexpected instance")
    vectors, seal, events, counts = predictions(frame.select(ARRIVAL), frame.select(HISTORY))
    data = outcomes(frame.select(LABEL), events, vectors, counts)
    return dict(file=spec, sha256=sha, predictions_sha256=seal, **data)


def totals(rows):
    if isinstance(rows[0], dict):
        return {key: totals([r[key] for r in rows]) for key in rows[0]}
    return sum(rows)


def reproduce(files):
    batch = [run(*pair) for pair in files]
    check(len(set(x["sha256"] for x in batch)) == len(batch), "duplicate files")
    return dict(source=ROOT, files=batch,
                total=totals([{k: x[k] for k in ("links", "rules")} for x in batch]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("smoke", "collect", "verify"):
        mode.add_argument("--" + name, action="store_true")
    args = parser.parse_args()
    check(not set(TRIAL) & set(CONTROL) and len(set(CONTROL)) == 6, "file split")
    if args.verify:
        saved = json.loads(Path(__file__).with_name("results472r.json").read_text("utf-8-sig"))
    report = reproduce(TRIAL if args.smoke else CONTROL)
    if args.verify:
        check(report == saved, "saved counts or digests differ")
        print("472R verified. Six input files, five complete prediction vectors per file.")
    else:
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
