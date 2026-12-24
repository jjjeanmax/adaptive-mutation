"""Audit one UTC cohort of public CI state notices. Offline unless --online is passed.

From this directory:
  python -B ci121.py                # validate and print saved aggregates
  python -B ci121.py --online       # repeat two read-only aggregate queries and compare
Neither mode writes files. No task identifiers are returned by either query.
"""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, Request, build_opener

HERE = Path(__file__).resolve().parent
SAVED = HERE / "ci121_result.json"
ENDPOINT = "https://play.clickhouse.com/"
DAY = "2023-02-01"
DAY_FILTER = f"""started_at >= toDateTime('{DAY} 00:00:00','UTC')
    AND started_at < toDateTime('{DAY} 00:00:00','UTC') + INTERVAL 1 DAY"""
SCOPE = f"FROM default.workflow_jobs WHERE {DAY_FILTER}"
KEY = "repository, run_id, run_attempt, id"

# Only integer totals leave the server. Rows are selected by started_at, not by delivery.
ROWS = f"""SELECT count(), uniqExact(id), uniqExact(({KEY})), uniqExact(status),
    countIf(status='queued'), countIf(status='in_progress'),
    countIf(status='completed'), countIf(status='waiting')
{SCOPE} FORMAT TSV"""
ROW_FIELDS = "rows ids keys statuses queued in_progress completed waiting".split()
JOBS = f"""SELECT count(), countIf(ni=0 AND nf=0), countIf(ni>0 AND nf=0),
    countIf(ni=0 AND nf>0), countIf(ni>0 AND nf>0), countIf(ni>1), countIf(nf>1),
    countIf(ok), countIf(ok AND e>=toDateTime('{DAY} 00:00:00','UTC')+INTERVAL 1 DAY),
    countIf(ok AND a<b), countIf(ok AND a=b), countIf(ok AND a>b),
    countIf(ok AND a>=b+INTERVAL 2 SECOND),
    countIf(ok AND a<e), countIf(ok AND a=e), countIf(ok AND a>e),
    countIf(ok AND a>=e+INTERVAL 2 SECOND AND a<b),
    countIf(ok AND a>=e+INTERVAL 2 SECOND AND a=b),
    countIf(ok AND a>=e+INTERVAL 2 SECOND AND a>b),
    countIf(ok AND a>=s+INTERVAL 2 SECOND), countIf(ok AND b>=e+INTERVAL 2 SECOND),
    countIf(ok AND a<s), countIf(ok AND b<e)
FROM (
    SELECT countIf(status='in_progress') AS ni, countIf(status='completed') AS nf,
        minIf(started_at,status='in_progress') AS s,
        minIf(completed_at,status='completed') AS e,
        minIf(updated_at,status='in_progress') AS a,
        minIf(updated_at,status='completed') AS b,
        ni=1 AND nf=1 AND e>s AND s=minIf(started_at,status='completed') AS ok
    {SCOPE}
    GROUP BY {KEY}
) FORMAT TSV"""
JOB_FIELDS = """keys neither progress_only completion_only both repeated_progress repeated_completion
    eligible ends_after_day in_order same_second reversed reversed_ge2s
    progress_before_end progress_at_end progress_after_end
    late_ge2s_in_order late_ge2s_same_second late_ge2s_reversed
    progress_minus_start_ge2s completion_minus_end_ge2s
    progress_before_start completion_before_end""".split()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect from public playground")


def totals(query, names):
    # No credentials, no raw row retrieval, and no local cache of returned identifiers.
    req = Request(ENDPOINT + "?query=" + quote(query), method="GET")
    with build_opener(NoRedirect()).open(req, timeout=30) as reply:
        require(reply.status == 200 and reply.url == req.full_url, "unexpected response")
        raw = reply.read(1025)
    fields = raw.rstrip(b"\n").split(b"\t")
    require(len(raw) <= 1024 and len(fields) == len(names) and all(f.isdigit() for f in fields),
            "expected one bounded numeric aggregate row")
    return dict(zip(names, map(int, fields)))


def replay_bounds(jobs, terminal):
    """Bounds on wrong final statuses over both possible orders within a second."""
    completed = "completed"
    forward = ("in_progress", completed)
    backward = forward[::-1]
    orders = {"in_order": (forward,), "reversed": (backward,),
              "same_second": (forward, backward)}
    lower = upper = 0
    for group, variants in orders.items():
        wrong = []
        for variant in variants:
            state = None
            for notice in variant:
                if not terminal or state != completed:
                    state = notice
            wrong.append(int(state != completed))
        lower += jobs[group] * min(wrong)
        upper += jobs[group] * max(wrong)
    return lower, upper


def summary(rows, jobs):
    for counts, names in ((rows, ROW_FIELDS), (jobs, JOB_FIELDS)):
        require(set(counts) == set(names) and
                all(type(n) is int and n >= 0 for n in counts.values()), "invalid totals")
    n = jobs["eligible"]
    require(rows["keys"] == jobs["keys"] == rows["ids"] and rows["statuses"] == 4,
            "changed key or status coverage")
    require(rows["rows"] == sum(rows[k] for k in ROW_FIELDS[4:]), "row partition")
    require(jobs["keys"] == sum(jobs[k] for k in JOB_FIELDS[1:5]), "pair partition")
    for status, single, repeated in (("completed", "completion_only", "repeated_completion"),
                                     ("in_progress", "progress_only", "repeated_progress")):
        require(rows[status] >= jobs[single] + jobs["both"] + jobs[repeated], "notice multiplicity")
    order = ("in_order", "same_second", "reversed")
    require(0 < n <= jobs["both"] and n == sum(jobs[k] for k in order)
            == sum(jobs[k] for k in ("progress_before_end", "progress_at_end", "progress_after_end")),
            "time partition")
    require(all(jobs[k] <= n for k in JOB_FIELDS[8:]) and jobs["reversed_ge2s"] <= jobs["reversed"],
            "invalid subgroup")
    late = sum(jobs["late_ge2s_" + k] for k in order)
    require(late <= jobs["progress_after_end"] and
            all(jobs["late_ge2s_" + k] <= jobs[k] for k in order), "late progress partition")
    # Replay only the two distinct notifications of the same job/attempt. Do not infer
    # sub-second order from equal DateTime values. Completion is the reference final state.
    minimum, maximum = replay_bounds(jobs, terminal=False)
    terminal_min, terminal_max = replay_bounds(jobs, terminal=True)
    require(terminal_min == terminal_max, "terminal rule depends on ties")
    return {
        "source": "https://clickhouse.com/blog/monitor-github-action-workflow-job-queues",
        "endpoint": ENDPOINT, "cohort_started_at_utc_day": DAY,
        "query_sha256": [hashlib.sha256(q.encode()).hexdigest() for q in (ROWS, JOBS)],
        "rows": rows, "jobs": jobs,
        "replay": {
            "eligible_job_attempts": n,
            "excluded_job_attempts": jobs["keys"] - n,
            "wrong_final_if_last_record_wins_min": minimum,
            "wrong_final_if_last_record_wins_max": maximum,
            "wrong_final_if_completion_is_terminal": terminal_max,
            "progress_recorded_ge2s_after_end": late,
            "late_progress_before_completion_notice": jobs["late_ge2s_in_order"],
        },
        "scope": ("CI only. Compare final states after both records by updated_at, not actual delivery. "
                  "Ties in recorded seconds are unordered. No incident or autonomy labels. "
                  "Two-second comparisons refer to stored timestamps, without clock calibration.")
    }


def online():
    return summary(totals(ROWS, ROW_FIELDS), totals(JOBS, JOB_FIELDS))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="repeat aggregate counts, no file writes")
    args = parser.parse_args()
    saved = json.loads(SAVED.read_bytes())
    require(saved == summary(saved["rows"], saved["jobs"]), "saved values or SQL changed")
    if args.online:
        require(online() == saved, "live count differs from saved aggregate")
    print(json.dumps(saved, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
