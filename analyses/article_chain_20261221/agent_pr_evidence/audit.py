"""Audit task-to-change links. Only aggregate counts can leave this program."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

import polars as pl

if __package__:
    from .releases import inputs
else:
    from releases import inputs


HERE = Path(__file__).resolve().parent
c = pl.col


def columns(streams, table, names):
    frames = []
    for path, stream in streams.items():
        if path.startswith(table + "/") or path == table + ".parquet":
            stream.seek(0)
            frames.append(pl.read_parquet(stream, columns=names))
    return pl.concat(frames)


def check(test, why):
    if not test:
        raise ValueError(why)


def time(name, frame):
    field = c(name)
    if frame.schema[name] == pl.String:
        field = field.str.to_datetime(time_zone="UTC")
    return field.dt.epoch("s")


def unique_ids(frame, key):
    return frame.filter(c(key).is_not_null() & (pl.len().over(key) == 1))


def multiplicity(frame, key):
    values = frame[key]
    return {"none": (values == 0).sum(), "single": (values == 1).sum(),
            "multiple": (values > 1).sum(), "unknown": values.null_count()}


def latest_prior(timeline, events):
    # One row per task. Read only the earliest associated session creation time.
    from collections import defaultdict
    from bisect import bisect_left

    starts = defaultdict(list)
    at = timeline.group_by("tid", "repo", "t").agg(c("s").min())
    for task, repo, made, first in at.iter_rows():
        if None not in (task, repo, made, first):
            starts[repo].append((max(made, first), made, task))

    # Prefix maxima by creation time for eligible tasks, with explicit ties.
    indices = {}
    for repo, entries in starts.items():
        times, labels, ties = [], [], []
        best, choice = None, None
        for start, made, task in sorted(entries):
            if best is None or made > best:
                best, choice = made, task
            elif made == best:
                choice = None
            times.append(start)
            labels.append(choice)
            ties.append(choice is None)
        indices[repo] = times, labels, ties
    guesses, tied = [], []
    for repo, merge in events.select("repo", "merge").iter_rows():
        times, labels, ties = indices.get(repo, ([], [], []))
        last = bisect_left(times, merge) - 1
        guesses.append(labels[last] if last >= 0 else None)
        tied.append(last >= 0 and ties[last])
    return events.with_columns(pl.Series("latest", guesses, dtype=pl.String),
                               pl.Series("tie", tied, dtype=pl.Boolean))


def compare(frame):
    truth = frame["ref"]
    out = {"all": frame.height, "unknown_reference": truth.null_count()}
    for rule in ("latest", "strict_key"):
        guess = frame[rule]
        counts = {"correct": (guess == truth).sum(), "wrong": (guess != truth).sum(),
                  "uncertain": (truth.is_not_null() & guess.is_null()).sum()}
        check(sum(counts.values()) + truth.null_count() == frame.height, "counts do not sum")
        out[rule] = counts
    return out


def linkage(streams, sessions):
    ref = columns(streams, "pull_requests", ["id", "created_by_tasks", "created_by_sessions"])
    labels = unique_ids(ref, "id").select(
        c("id").cast(pl.Int64).alias("pid"),
        c("created_by_tasks").list.eval(pl.element().struct.field("id")).alias("tasks"),
        c("created_by_sessions").list.eval(pl.element().struct.field("id")).alias("sessions")
    ).with_columns(
        c("tasks").list.drop_nulls().list.n_unique().alias("nt"),
        c("sessions").list.drop_nulls().list.n_unique().alias("ns"),
    ).with_columns(pl.when(c("nt") == 1).then(c("tasks").list.drop_nulls().list.first()).alias("ref"))
    joined = sessions.join(labels, on="pid", how="inner", validate="m:1")
    ref_pairs = labels.select("pid", c("sessions").alias("sid")).explode(
        "sid", empty_as_null=True
    ).drop_nulls().unique()
    fwd_pairs = sessions.select("pid", "sid").drop_nulls().unique()
    matched = ref_pairs.join(fwd_pairs, on=["pid", "sid"])
    return labels, {
        "tasks_per_change": multiplicity(labels, "nt"),
        "sessions_per_change": multiplicity(labels, "ns"),
        "forward_session_pairs": fwd_pairs.height, "reverse_session_pairs": ref_pairs.height,
        "agreeing_session_pairs": matched.height,
        "linked_sessions_without_task_in_reverse": (~joined["tasks"].list.contains(joined["tid"])).sum(),
        "linked_sessions_unknown_task_in_reverse": joined["tasks"].list.contains(joined["tid"]).null_count(),
    }


def compare_release(streams, prs):
    raw = columns(streams, "pull_request", ["id", "number", "created_at", "closed_at", "merged_at"])
    second = unique_ids(raw, "id").select(
        c("id").cast(pl.Int64).alias("pid"), c("number").alias("number2"),
        time("created_at", raw).alias("created2"), time("merged_at", raw).alias("merge2"),
        time("closed_at", raw).alias("closed2"),
    )
    common = unique_ids(prs, "pid").join(second, on="pid", validate="1:1")
    a, b = common["merge"], common["merge2"]
    first, other = a.is_not_null(), b.is_not_null()
    april = int(datetime(2026, 4, 1, tzinfo=timezone.utc).timestamp())
    return {
        "second_rows": raw.height, "second_unique_ids": second.height, "overlap": common.height,
        "different_numbers": (common["number"] != common["number2"]).sum(),
        "missing_numbers": (common["number"].is_null() | common["number2"].is_null()).sum(),
        "different_creation": (common["created"] != common["created2"]).sum(),
        "missing_creation": (common["created"].is_null() | common["created2"].is_null()).sum(),
        "merged_both": (first & other).sum(), "merged_same_second": (a == b).sum(),
        "merged_different_second": (a != b).sum(),
        "merged_neither": (~first & ~other).sum(),
        "merged_agentlogs_only": (first & ~other).sum(),
        "merged_agentlogs_only_april_onward": (first & ~other & (a >= april)).sum(),
        "merged_aidev_only": (~first & other).sum(),
        "closed_same_second": (common["closed"] == common["closed2"]).sum(),
        "closed_different_second": (common["closed"] != common["closed2"]).sum(),
        "missing_one_or_both_closed": (common["closed"].is_null() | common["closed2"].is_null()).sum(),
    }


def report(streams):
    tasks = columns(streams, "agent_tasks", ["id", "repository", "created_at"])
    raw = columns(streams, "agent_sessions", ["id", "task", "created_at", "pull_request_artifact"])
    changes = columns(streams, "pull_requests",
                      ["id", "number", "graphql_id", "repository", "created_at", "merged_at", "closed_at"])
    for frame in (raw, tasks):
        check(unique_ids(frame, "id").height == frame.height, "missing or repeated session or task")
    art = c("pull_request_artifact").struct
    timeline = raw.select(
        c("id").alias("sid"), c("task").struct.field("id").alias("tid"),
        time("created_at", raw).alias("s"), art.field("id").cast(pl.Int64).alias("pid"),
        art.field("graphql_id").alias("declared_graph"), art.field("number").alias("declared_num"),
    ).join(tasks.select(
        c("id").alias("tid"), time("created_at", tasks).alias("t"),
        c("repository").struct.field("full_name").alias("repo")
    ), on="tid", how="left", validate="m:1")
    prs = changes.select(
        c("id").cast(pl.Int64).alias("pid"), c("graphql_id").alias("graph"), "number",
        c("repository").struct.field("full_name").alias("repo"),
        time("merged_at", changes).alias("merge"), time("created_at", changes).alias("created"),
        time("closed_at", changes).alias("closed"),
    )
    keys = unique_ids(prs, "pid")
    events = keys.drop_nulls("merge")
    guesses = latest_prior(timeline.select("tid", "repo", "t", "s"), events)
    links = timeline.join(keys, on="pid", suffix="_pr", validate="m:1")
    merged = links.drop_nulls("merge").with_columns(
        pl.when(c("t").is_not_null() & c("s").is_not_null())
        .then(pl.max_horizontal("t", "s")).alias("ready")
    )
    prior = merged.filter(c("ready") < c("merge"))
    guessed = prior.group_by("pid").agg(
        pl.when(c("tid").n_unique() == 1).then(c("tid").first()).alias("strict_key"),
        c("tid").n_unique().alias("choices")
    )
    guesses = guesses.join(guessed, on="pid", how="left", validate="1:1")
    # Reverse links and end times enter the audit after computing both guesses.
    labels, multiplicities = linkage(streams, timeline)
    check(multiplicities["linked_sessions_without_task_in_reverse"]
          + multiplicities["linked_sessions_unknown_task_in_reverse"] <= links.height,
          "unreconciled task links")
    completed = columns(streams, "agent_sessions", ["id", "completed_at"])
    ends = completed.select(c("id").alias("sid"), time("completed_at", completed).alias("end"))
    prior = prior.join(ends, on="sid", validate="1:1")
    finished = prior.filter(c("end") < c("merge")).select("pid").unique()
    scored = guesses.join(labels, on="pid", validate="1:1")
    check(scored.height == events.height, "missing reverse relation")
    singleton = scored.filter(c("nt") == 1)
    check(singleton["ref"].null_count() == 0, "unidentifiable singleton")
    anti = singleton.join(finished, on="pid", how="anti")
    have_earlier = singleton.join(finished, on="pid", how="semi")
    check(anti.height + have_earlier.height == singleton.height, "mismatched completion groups")
    missing_key = timeline.filter(c("pid").is_null())
    return {
        "tasks": tasks.height, "sessions": raw.height, "changes": prs.height,
        "changes_missing_id": prs["pid"].null_count(), "changes_unique_id": keys.height,
        "merged_total": prs["merge"].is_not_null().sum(), "merged_unique": events.height,
        "merged_created_after_merge": (events["created"] > events["merge"]).sum(),
        "merged_created_missing": events["created"].null_count(),
        "merged_ends_equal_merge": (events["merge"] == events["closed"]).sum(),
        "sessions_without_numeric_change": timeline["pid"].null_count(),
        "missing_numeric_with_graphql": missing_key["declared_graph"].is_not_null().sum(),
        "missing_numeric_with_number": missing_key["declared_num"].is_not_null().sum(),
        "sessions_with_link": links.height, "missing_task_time": timeline["t"].null_count(),
        "missing_session_time": timeline["s"].null_count(), "missing_task_repo": timeline["repo"].null_count(),
        "linked_sessions_with_merge": merged.height,
        "linked_ready_after_merge": (merged["ready"] > merged["merge"]).sum(),
        "linked_ready_equal_merge_second": (merged["ready"] == merged["merge"]).sum(),
        "linked_ready_unknown": merged["ready"].null_count(),
        "sessions_with_id_without_unique_pr": timeline["pid"].is_not_null().sum() - links.height,
        "links_different_repository": (links["repo"] != links["repo_pr"]).sum(),
        "links_different_number": (links["declared_num"] != links["number"]).sum(),
        "links_different_graphql": (links["declared_graph"] != links["graph"]).sum(),
        "links_missing_number": (links["declared_num"].is_null() | links["number"].is_null()).sum(),
        "links_missing_graphql": (links["declared_graph"].is_null() | links["graph"].is_null()).sum(),
        "links_missing_repository": (links["repo"].is_null() | links["repo_pr"].is_null()).sum(),
        "incoming": multiplicities, "tasks_per_merged": multiplicity(scored, "nt"),
        "sessions_per_merged": multiplicity(scored, "ns"),
        "earlier_tasks_per_merged": multiplicity(scored.with_columns(c("choices").fill_null(0)), "choices"),
        "last_ties": guesses["tie"].sum(), "earlier_sessions": prior.height,
        "earlier_finished": (prior["end"] < prior["merge"]).sum(),
        "earlier_finished_same_second": (prior["end"] == prior["merge"]).sum(),
        "earlier_finished_later": (prior["end"] > prior["merge"]).sum(),
        "earlier_missing_end": prior["end"].null_count(),
        "merged_with_earlier_completion": finished.height,
        "merged_with_unique_reference": compare(singleton),
        "merged_singleton_with_tied_last": singleton["tie"].sum(),
        "merged_singleton_with_multiple_sessions": compare(singleton.filter(c("ns") > 1)),
        "merged_unique_reference_with_earlier_completion": compare(have_earlier),
        "merged_unique_reference_without_earlier_completion": compare(anti),
        "aidev": compare_release(streams, prs),
    }


def verify(streams):
    check(report(streams) == json.loads((HERE / "result.json").read_bytes()), "changed results")
    print("OK AgentLogs and AIDev aggregate evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true")
    if parser.parse_args().verify:
        verify(inputs())
    else:
        print(json.dumps(report(inputs()), indent=2, sort_keys=True, allow_nan=False))
