"""Offline checks with fabricated job records and the published totals only."""

import json
from pathlib import Path
import unittest

import external243d as e


def stamp(sec):
    return f"{e.DAY}T00:00:{sec:02}Z"


def job(n, event="push", **kw):
    record = dict(
        repository_id=1, workflow_id=7, head_sha="same", job_name="work",
        run_id=n, job_id=n, run_attempt=1, event=event, from_fork=False,
        runner_labels=["a", "b"], runner_assigned=True, job_conclusion="success",
        run_created_at=stamp(1), job_created_at=stamp(2), job_started_at=stamp(3),
        job_completed_at=stamp(8), collected_at=stamp(12),
    )
    record.update(kw)
    return record


class Jobs(unittest.TestCase):
    def test_one_pair_without_outcome_selection(self):
        rows = [job(1), job(2), job(3, "schedule", job_conclusion="failure",
                                      runner_labels=["b", "a"]), job(4, "merge_group")]
        a = e.analyze(rows)
        self.assertEqual(a, e.analyze(reversed(rows)))
        self.assertEqual(a["pair_count"], 1)
        self.assertEqual(a["outcomes_in_start_order"], {"success -> failure": 1})
        self.assertEqual(a["events_in_start_order"], {"push -> schedule": 1})
        self.assertEqual(a["paired"]["collection"]["after_end"], 2)

    def test_all_match_dimensions_and_distinct_runs(self):
        for changes in (dict(repository_id=2), dict(workflow_id=4), dict(head_sha="other"),
                        dict(job_name="other"), dict(runner_labels=["a"]), dict(from_fork=True),
                        dict(run_id=1)):
            with self.subTest(changes=changes):
                self.assertEqual(e.analyze([job(1), job(2, "schedule", **changes)])["pair_count"], 0)

    def test_duplicates_unordered_and_missing(self):
        rows = [job(1), job(1), job(1, "schedule"), job(2, run_attempt=2),
                job(3, job_started_at=stamp(1)), job(4, run_created_at=stamp(4)),
                job(5, job_completed_at=stamp(1)), job(6, job_created_at=stamp(3)),
                job(7, from_fork=None), job(8, job_id=None), job(9, collected_at="bad"),
                job(10, job_conclusion=None)]
        result = e.analyze(rows)
        counts = result["filter"]
        self.assertEqual(counts["duplicate_rows"], 3)
        self.assertEqual(counts["invalid_order"], 3)
        for k in ("retry", "same_creation_start", "missing_fields", "bad_identity",
                  "missing_time", "unknown_outcome"):
            self.assertEqual(counts[k], 1)
        self.assertEqual(result["eligible"]["n"], 0)
        self.assertIsNone(result["paired"]["creation_to_start_s"])

    def test_registration_is_not_archive_time(self):
        result = e.analyze(job(i, collected_at=stamp(sec))
                           for i, sec in enumerate([2, 3, 8, 11], 1))
        self.assertEqual(set(result["eligible"]["collection"].values()), {1})
        self.assertEqual(result["eligible"]["creation_to_start_s"]["median"], 1)
        self.assertEqual(result["eligible"]["completion_to_collection_s"]["max"], 3)

    def test_published_totals(self):
        a = json.loads(Path(e.__file__).with_suffix(".json").read_text("utf-8"))
        self.assertEqual(a["source"]["revision"], e.REV)
        f = dict(a["filter"])
        self.assertEqual(f.pop("rows"), sum(f.values()))
        self.assertEqual(f["eligible"], a["eligible"]["n"])
        for section in ("eligible", "paired"):
            for counts in ("outcomes", "collection"):
                self.assertEqual(sum(a[section][counts].values()), a[section]["n"])
        self.assertEqual(a["pair_count"] * 2, a["paired"]["n"])
        self.assertEqual(a["pair_count"], sum(a["events_in_start_order"].values()))
        outcomes = a["outcomes_in_start_order"]
        self.assertEqual(a["pair_count"], sum(outcomes.values()))
        same = sum(n for k, n in outcomes.items() if len(set(k.split(" -> "))) == 1)
        self.assertEqual(a["same_outcome"], same)


if __name__ == "__main__":
    unittest.main()
