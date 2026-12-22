"""Reproduce the AgentLogs run-link audit without reading command logs."""

import argparse
from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from urllib.request import urlopen

import polars as pl


REVISION = "26d873c4774c19038b3bfe53acf5931bf5d5798f"
BASE = "https://huggingface.co/datasets/risenlab/agentlogs/resolve/" + REVISION + "/"
HERE = Path(__file__).resolve().parent
FILES = {
    "agent_tasks/part_00000_of_00001.parquet":
        (83682890, "d6754ac41823f9321bbff73ffa06fdd1c395e3c7b082715d2f5ba6792dec85e5"),
    "agent_sessions/part_00000_of_00003.parquet":
        (87550478, "15122865a7cece4d24ccba24eeb774a6d776d68e306345f02f20d8c4b426bad5"),
    "agent_sessions/part_00001_of_00003.parquet":
        (88159082, "83d15bb3a45aaaef40dc760e231a2ecd40afc168e141278e157614a4c6ce3986"),
    "agent_sessions/part_00002_of_00003.parquet":
        (67354251, "a6e796d42d1858da67bac9ff1a2c84f9b31e50515ce770f0ece976b3388da994"),
    "workflow_runs/part_00000_of_00001.parquet":
        (83264753, "187168b590003db8c3766cbae56131a6317c6a798491056960391299fb5cc59d"),
}
SCHEMAS = {
    "docs/schema/agent_task.md":
        (6367, "b783fd013f8e659552b0b5acd6a8e4ecc7682821556046a399b05117110644d6"),
    "docs/schema/agent_session.md":
        (5405, "51412be2b270172a8ce440b7dc4ba7d17b80d77fd0f55c9c19e0d7c3ba244f5a"),
    "docs/schema/workflow_run.md":
        (4653, "838d32374e8b1920135e038f4fa1664425b0b98ecd0b9e53c3676cfaff2fc8d2"),
}


def fetch(path, pin):
    size, digest = pin
    for suffix in ("", "?download=true"):
        try:
            with urlopen(BASE + path + suffix, timeout=120) as response:
                body = response.read(size + 1)
            break
        except OSError:
            if suffix:
                raise RuntimeError(f"Unable to read {path}") from None
    if len(body) != size or sha256(body).hexdigest() != digest:
        raise ValueError(f"Unexpected size or digest for {path}")
    return BytesIO(body)


def inputs():
    for path, pin in SCHEMAS.items():
        fetch(path, pin).close()
    sessions = []
    for path, pin in FILES.items():
        source = fetch(path, pin)
        if path.startswith("agent_tasks/"):
            tasks = pl.read_parquet(source, columns=["id", "repository", "sessions", "created_at"])
        elif path.startswith("agent_sessions/"):
            sessions.append(pl.read_parquet(source, columns=[
                "id", "task", "session_index", "workflow_run", "created_at", "completed_at"
            ]))
        else:
            runs = pl.read_parquet(source, columns=["id", "repository", "run_started_at"])
            return tasks, pl.concat(sessions), runs, source
        source.close()
    raise ValueError("Missing runs")


def temporal(candidates, runs):
    """Only creation times enter the candidate set. Never look at a run key."""
    starts = defaultdict(list)
    for repo, t, s, label in candidates.select("repo", "t", "s", "sid").iter_rows():
        if t is not None and s is not None:
            starts[repo].append((max(t, s), s, label))
    for items in starts.values():
        items.sort()
    latest, window, counts, ties = [], [], [], []
    previous = object()
    for repo, now in runs.select("repo", "now").iter_rows():
        if repo != previous:
            previous = repo
            i, peak, choice = 0, None, None
            batch, recent = starts.get(repo, []), []
        if now is None or repo is None:
            latest.append(None)
            window.append(None)
            counts.append(None)
            ties.append(False)
            continue
        while i < len(batch) and batch[i][0] < now:
            _, stamp, value = batch[i]
            i += 1
            if peak is None or stamp > peak:
                peak, choice = stamp, value
            elif stamp == peak:
                choice = None
            recent.append(stamp)
        recent = [stamp for stamp in recent if stamp >= now - 60_000]
        latest.append(choice)
        window.append(choice if recent else None)
        counts.append(len(recent))
        ties.append(peak is not None and choice is None)
    return runs.with_columns(
        pl.Series("latest", latest, dtype=pl.Int64),
        pl.Series("latest_60s", window, dtype=pl.Int64),
        pl.Series("n60", counts, dtype=pl.Int64),
        pl.Series("tie", ties, dtype=pl.Boolean),
    ).with_columns(
        pl.when(pl.col("n60") == 1).then("latest_60s").alias("unique_60s")
    )


def multiple_open(sessions, runs):
    """Retrospective stratum only, requiring both endpoints."""
    starts, ends = defaultdict(list), defaultdict(list)
    for repo, stamp, end in sessions.select("repo", "s", "end").iter_rows():
        if stamp is not None and end is not None and stamp < end:
            starts[repo].append(stamp)
            ends[repo].append(end)
    for repo in starts:
        starts[repo].sort()
        ends[repo].sort()
    return pl.Series("overlap", [
        now is not None and repo is not None and
        bisect_right(starts[repo], now) - bisect_right(ends[repo], now) >= 2
        for repo, now in runs.select("repo", "now").iter_rows()
    ], dtype=pl.Boolean)


def tally(frame, rules):
    result = {"total": frame.height, "reference_unknown": frame["ref"].null_count()}
    for name in rules:
        guess, truth = frame[name], frame["ref"]
        counts = {
            "correct": (guess == truth).sum(),
            "wrong": (guess != truth).sum(),
            "uncertain": (guess.is_null() & truth.is_not_null()).sum(),
        }
        if sum(counts.values()) + result["reference_unknown"] != frame.height:
            raise ValueError("Outcome counts do not sum to all runs")
        result[name] = counts
    return result


def order_counts(frame, field):
    time, start = frame[field], frame["now"]
    return {
        "earlier": (time < start).sum(),
        "equal": (time == start).sum(),
        "later": (time > start).sum(),
        "unknown": (time.is_null() | start.is_null()).sum(),
    }


def compute(tasks, sessions, runs, stream):
    c = pl.col
    for frame in (tasks, sessions, runs):
        if frame["id"].null_count() or frame["id"].n_unique() != frame.height:
            raise ValueError("Missing or repeated table key")
    task_index = tasks.select(
        c("id").alias("tid"), c("created_at").dt.epoch("ms").alias("t"),
        c("repository").struct.field("full_name").alias("repo"), "sessions",
    ).explode("sessions", empty_as_null=True).select(
        "tid", "t", "repo", c("sessions").struct.field("id").alias("session"),
        c("sessions").struct.field("session_index").alias("position"),
    ).drop_nulls(["session", "position"]).filter(
        (pl.len().over("session") == 1) & (pl.len().over("tid", "position") == 1)
    )
    anonymous = sessions.with_row_index("sid").select(
        c("sid").cast(pl.Int64), c("id").alias("session"),
        c("task").struct.field("id").alias("tid"), c("session_index").alias("position"),
        c("created_at").dt.epoch("ms").alias("s"),
        c("workflow_run").struct.field("id").alias("rid"),
        c("workflow_run").struct.field("repository").struct.field("full_name").alias("declared"),
    ).with_columns(pl.len().over("rid").alias("multiplicity"))
    valid = anonymous.join(task_index, on=["session", "tid", "position"], validate="1:1").drop_nulls("repo")
    clocks = runs.select(
        c("id").alias("rid"), c("repository").struct.field("full_name").alias("repo"),
        c("run_started_at").dt.epoch("ms").alias("now")
    ).sort("repo", "now")
    predictions = temporal(valid, clocks)
    unique = valid.filter(c("rid").is_not_null() & (c("multiplicity") == 1) &
                          (c("declared") == c("repo")))
    predictions = predictions.join(
        unique.select("rid", "repo", "t", "s", c("sid").alias("key")),
        on=["rid", "repo"], how="left", validate="1:1",
    ).with_columns(
        pl.when((c("t") < c("now")) & (c("s") < c("now"))).then("key").alias("strict_key"),
    )

    # Unseal the reverse reference and completion times only after both predictions.
    stream.seek(0)
    ref = pl.read_parquet(stream, columns=["id", "session"]).select(
        c("id").alias("rid"), c("session").struct.field("id").alias("session")
    )
    ref = ref.join(anonymous.select("session", c("sid").alias("ref")), on="session", how="left")
    full = valid.join(sessions.select(
        c("id").alias("session"), c("completed_at").dt.epoch("ms").alias("end")
    ), on="session")
    final = predictions.with_columns(multiple_open(full, predictions)).join(
        ref.select("rid", "ref"), on="rid", how="left", validate="1:1")
    present = anonymous.filter(c("rid").is_not_null())
    matched = present.join(clocks.select("rid"), on="rid", how="semi")
    missing = final.join(present.select("rid"), on="rid", how="anti")
    rules = ("key", "strict_key", "latest", "latest_60s", "unique_60s")
    return {
        "revision": REVISION,
        "independent_reference": False,
        "rows": {
            "tasks": tasks.height, "sessions": sessions.height, "runs": runs.height,
            "reciprocal_sessions": valid.height,
            "open_end_reciprocal_sessions": full["end"].null_count(),
            "sessions_without_key": sessions.height - present.height,
            "sessions_with_key_but_no_run": present.height - matched.height,
            "sessions_with_nonunique_key": present.filter(c("multiplicity") != 1).height,
            "sessions_matching_run": matched.height,
            "runs_without_start": clocks["now"].null_count(),
            "runs_without_reverse": ref["session"].null_count(),
            "runs_reverse_without_session": ref["ref"].null_count() - ref["session"].null_count(),
        },
        "key_task_created": order_counts(final, "t"),
        "key_session_created": order_counts(final, "s"),
        "selection": {
            "latest_ties": final["tie"].sum(),
            "no_candidate_60s": (final["n60"] == 0).sum(),
            "one_candidate_60s": (final["n60"] == 1).sum(),
            "several_candidates_60s": (final["n60"] > 1).sum(),
        },
        "all_runs": tally(final, rules),
        "multiple_open": tally(final.filter(c("overlap")), rules),
        "both_created_earlier": tally(final.filter(c("strict_key").is_not_null()), rules),
        "missing_or_not_earlier": tally(final.filter(c("strict_key").is_null()), rules),
        "no_forward_id": tally(missing, rules),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="compare all totals to result.json")
    args = parser.parse_args()
    result = compute(*inputs())
    if args.verify:
        if result != json.loads((HERE / "result.json").read_text(encoding="utf-8")):
            raise SystemExit("AgentLogs run-link aggregate mismatch")
        print("AgentLogs run-link aggregate verified")
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
