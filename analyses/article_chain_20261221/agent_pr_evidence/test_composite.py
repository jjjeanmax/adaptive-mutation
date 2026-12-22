"""Cross-release composite matching tests with invented public-style identifiers."""
import unittest

import polars as pl

if __package__:
    from . import composite as audit
    from .test_audit import archive
else:
    import composite as audit
    from test_audit import archive


def data():
    x = archive([{"id": "A"}])
    left = pl.read_parquet(x["pull_requests/"].getvalue()).with_columns(
        pl.lit({"full_name": "demo/Pr"}).alias("repository"))
    right = pl.read_parquet(x["pull_request.parquet"].getvalue()).with_columns(
        pl.lit("https://api.github.com/repos/demo/pr").alias("repo_url"),
        pl.lit("https://github.com/Demo/pr/pull/2").alias("html_url"),
        pl.lit(95, dtype=pl.Int64).alias("id"))
    return left, right


class TestComposite(unittest.TestCase):
    def test_numeric_id_different(self):
        left, right = data()
        matched, coverage = audit.identities(audit.left_data(left), audit.right_data(right))
        self.assertEqual(coverage["both_unique_repo_number"], 1)
        self.assertEqual(matched.height, 1)
        result = audit.outcomes(matched)
        self.assertEqual(result["same_numeric_id"], 0)
        self.assertEqual(result["different_merge_second"], 1)
        self.assertEqual(result["same_close_second"], 1)

    def test_ambiguous_pairs(self):
        left, right = data()
        for a, b in [(pl.concat([left, left]), right), (left, pl.concat([right, right]))]:
            matched, _ = audit.identities(audit.left_data(a), audit.right_data(b))
            self.assertEqual(matched.height, 0)

    def test_inconsistent_rows(self):
        left, right = data()
        for field, value in [("html_url", "https://github.com/demo/pr/pull/3"),
                             ("repo_url", "https://api.github.com/repos/demo/other"),
                             ("created_at", "2026-01-01T00:00:02Z")]:
            new = right.with_columns(pl.lit(value).alias(field))
            matched, _ = audit.identities(audit.left_data(left), audit.right_data(new))
            self.assertTrue(matched.is_empty())

    def test_missing_result_does_not_change_matches(self):
        left, right = data()
        missing = right.with_columns(pl.lit(None, dtype=pl.String).alias("merged_at"))
        matched, _ = audit.identities(audit.left_data(left), audit.right_data(missing))
        self.assertEqual(audit.outcomes(matched)["merged_agentlogs_only"], 1)

    def test_controls_catch_same_second_collisions(self):
        x, y = data()
        other = y.with_columns(
            pl.lit("https://api.github.com/repos/demo/other").alias("repo_url"),
            pl.lit("https://github.com/demo/other/pull/2").alias("html_url"))
        matched, totals = audit.identities(audit.left_data(x), audit.right_data(other))
        self.assertEqual(matched.height, 0)
        self.assertEqual(totals["number_creation_different_repo"], 1)
        changed = y.with_columns(
            pl.lit(3).alias("number"),
            pl.lit("https://github.com/demo/pr/pull/3").alias("html_url"))
        matched, totals = audit.identities(audit.left_data(x), audit.right_data(changed))
        self.assertEqual(matched.height, 0)
        self.assertEqual(totals["repo_creation_different_numbers"], 1)


if __name__ == "__main__":
    unittest.main()
