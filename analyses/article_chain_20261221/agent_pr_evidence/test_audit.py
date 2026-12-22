"""Small synthetic cases. The tests require no network."""
from datetime import datetime
from io import BytesIO
import unittest

import polars as pl

if __package__:
    from . import audit
else:
    import audit


def archive(reverse=None):
    repo = {"full_name": "demo"}
    start = datetime(2026, 1, 1, 0, 0, 1)
    late = start.replace(second=3)
    instant = start.replace(second=4)
    tasks = pl.DataFrame({
        "id": ["A", "B", "C", "D"], "repository": [repo] * 4,
        "created_at": [start, late, instant, late],
    })
    sessions = pl.DataFrame({
        "id": ["a", "b", "c", "d"], "task": [{"id": letter} for letter in "ABCD"],
        "created_at": [start, late, instant, late],
        "completed_at": [late, instant, None, instant],
        "pull_request_artifact": [
            {"id": 100, "number": 2, "graphql_id": "p"}, None,
            {"id": 100, "number": 2, "graphql_id": "p"}, None,
        ],
    })
    changes = pl.DataFrame({
        "id": [100], "number": [2], "graphql_id": ["p"], "repository": [repo],
        "created_at": [start], "merged_at": [instant], "closed_at": [instant],
        "created_by_tasks": [reverse if reverse is not None else [{"id": "A"}, {"id": "C"}]],
        "created_by_sessions": [[{"id": "a"}, {"id": "c"}]],
    })
    other = pl.DataFrame({
        "id": [100], "number": [2], "created_at": ["2026-01-01T00:00:01Z"],
        "closed_at": ["2026-01-01T00:00:04Z"], "merged_at": ["2026-01-01T00:00:05Z"],
    })
    tables = {"agent_tasks/": tasks, "agent_sessions/": sessions, "pull_requests/": changes,
              "pull_request.parquet": other}
    files = {}
    for key, frame in tables.items():
        files[key] = BytesIO()
        frame.write_parquet(files[key])
    return files


class AuditTests(unittest.TestCase):
    def test_strict_seconds_and_unlabelled(self):
        result = audit.report(archive())
        self.assertEqual(result["earlier_sessions"], 1)
        self.assertEqual(result["earlier_finished"], 1)
        self.assertEqual(result["last_ties"], 1)
        self.assertEqual(result["merged_with_unique_reference"]["all"], 0)
        self.assertEqual(result["aidev"]["merged_different_second"], 1)

    def test_reverse_labels_do_not_change_predictions(self):
        for reference, key in [("A", "correct"), ("C", "wrong")]:
            result = audit.report(archive([{"id": reference}]))
            scored = result["merged_with_unique_reference"]
            self.assertEqual(scored["strict_key"][key], 1)
            self.assertEqual(scored["latest"]["uncertain"], 1)

    def test_session_delay_and_newer_task(self):
        timeline = pl.DataFrame({
            "repo": ["demo"] * 4, "t": [1, 2, 3, 5], "s": [1, 7, 4, 9], "tid": list("ABCD")
        })
        times = pl.DataFrame({"repo": ["demo"] * 4, "merge": [1, 4, 8, 10]})
        self.assertEqual(audit.latest_prior(timeline, times)["latest"].to_list(), [None, "A", "C", "D"])

    def test_numeric_only_and_unknown_key(self):
        source = archive()
        pr = pl.read_parquet(source["pull_requests/"].getvalue())
        pr = pr.with_columns(pl.lit(None, dtype=pl.Int64).alias("id"))
        source["pull_requests/"] = BytesIO()
        pr.write_parquet(source["pull_requests/"])
        result = audit.report(source)
        self.assertEqual(result["merged_total"], 1)
        self.assertEqual(result["merged_unique"], 0)
        self.assertEqual(result["sessions_with_id_without_unique_pr"], 2)
        self.assertEqual(result["incoming"]["linked_sessions_without_task_in_reverse"], 0)
        self.assertEqual(result["sessions_without_numeric_change"], 2)


if __name__ == "__main__":
    unittest.main()
