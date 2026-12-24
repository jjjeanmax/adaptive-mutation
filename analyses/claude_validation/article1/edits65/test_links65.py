"""Tests of links65.py.

Unit tests need only the standard library.  The comparison with the stored
links65.json needs both PDFs, the git repository (with revision 9639bfb for
the archive of the main series) and PyMuPDF; it reads their
locations from environment variables and is skipped with a message if any of
them is absent:
  A1_ROOT        base directory (default: current directory)
  A1_FULL_PDF    full edition, relative to A1_ROOT
  A1_SFEDU_PDF   SFedU edition, relative to A1_ROOT
  A1_REPO        git repository, relative to A1_ROOT
"""
import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import links65  # noqa: E402

PREFIX = "https://github.com/jjjeanmax/adaptive-mutation"


class TextTest(unittest.TestCase):
    def test_url_trailing_punctuation(self):
        self.assertEqual(links65.urls_in_text("URL: https://atlas.mitre.org/ (дата"),
                         ["https://atlas.mitre.org/"])
        self.assertEqual(links65.urls_in_text("к http://target:8080/resource."),
                         ["http://target:8080/resource"])

    def test_url_broken_after_slash(self):
        text = "см. https://example.org/a/\nb/c.html (дата"
        self.assertEqual(links65.urls_in_text(text), ["https://example.org/a/b/c.html"])

    def test_url_not_joined_with_next_word(self):
        text = "https://example.org/x\nURL: next"
        self.assertEqual(links65.urls_in_text(text), ["https://example.org/x"])

    def test_doi_across_line(self):
        text = "P. 709–745. DOI: \n10.1109/COMST.2019.2963791.\n[2] X"
        self.assertEqual(links65.dois_in_text(text), ["10.1109/comst.2019.2963791"])


class RepoUrlTest(unittest.TestCase):
    def test_tree(self):
        p = links65.parse_repo_url(PREFIX + "/tree/abc123/experiments/x", PREFIX)
        self.assertEqual(p, {"kind": "tree", "rev": "abc123", "path": "experiments/x"})

    def test_blob_with_fragment(self):
        p = links65.parse_repo_url(PREFIX + "/blob/abc/a/b.md#L3", PREFIX)
        self.assertEqual(p, {"kind": "blob", "rev": "abc", "path": "a/b.md"})

    def test_actions_and_foreign(self):
        p = links65.parse_repo_url(PREFIX + "/actions/runs/51331828409", PREFIX)
        self.assertEqual(p["kind"], "actions_run")
        self.assertIsNone(links65.parse_repo_url("https://doi.org/10.1/x", PREFIX))

    def test_check_with_fake_git(self):
        class FakeGit:
            def commit(self, rev):
                return "f" * 40 if rev == "good" else None

            def commit_date(self, sha):
                return "2026-01-01 00:00:00 +0000"

            def is_ancestor(self, sha, ref):
                return ref == "m"

            def object_type(self, sha, path):
                return "tree" if path == "ok/dir" else None

            def tree_entries(self, sha, path):
                return [{"name": path + "/a", "type": "blob", "object": "0" * 40}]

        r = links65.check_repo_url({"kind": "tree", "rev": "good", "path": "ok/dir"}, FakeGit(),
                                   {"main": "m", "branch": "b"})
        self.assertTrue(r["commit_exists"])
        self.assertTrue(r["path_exists"])
        self.assertEqual(r["contained_in"], {"branch": False, "main": True})
        r = links65.check_repo_url({"kind": "tree", "rev": "good", "path": "no"}, FakeGit(), {})
        self.assertFalse(r["path_exists"])
        r = links65.check_repo_url({"kind": "tree", "rev": "bad", "path": "ok/dir"}, FakeGit(), {})
        self.assertFalse(r["commit_exists"])
        self.assertFalse(r["path_exists"])

    def test_dump_is_stable(self):
        a = links65.dump({"b": 1, "a": "ё"})
        self.assertEqual(a, links65.dump({"a": "ё", "b": 1}))
        self.assertTrue(a.endswith(b"\n"))


class EvidenceTest(unittest.TestCase):
    def test_run_parts(self):
        self.assertEqual(links65.run_parts("a1-final-b029-cached_ip-switch"), (29, "cached_ip", "switch"))
        self.assertEqual(links65.run_parts("a1-final-b001-resolve_each_request-static"),
                         (1, "resolve_each_request", "static"))

    def test_gateway_summary(self):
        slices = {
            "a1-final-b001-gateway-switch": [{"path": "/resource", "latency_ms": 1000.5, "status": 503},
                                             {"path": "/resource", "latency_ms": 1.0, "status": 200}],
            "a1-final-b001-gateway-static": [{"path": "/resource", "latency_ms": 2.5, "status": 200},
                                             {"path": "/health", "latency_ms": 3000.0, "status": 200}],
            "a1-final-b002-cached_ip-switch": [{"path": "/resource", "latency_ms": 999.9, "status": 200}],
        }
        g = links65.gateway_summary(slices, {"a1-final-b001-gateway-switch"})
        self.assertEqual(g["resource_records"], 4)
        self.assertEqual(g["resource_records_ge_1000ms"], 1)
        self.assertEqual(g["status_of_records_ge_1000ms"], {"503": 1})
        self.assertTrue(g["sets_equal"])
        self.assertEqual(g["other_runs"], 2)
        self.assertEqual(g["max_latency_ms_other_runs"], 999.9)
        self.assertEqual(g["runs_with_record_ge_1000ms_by_mode"], {"switch": 1})
        self.assertEqual(g["other_runs_by_mode"], {"static": {"runs": 1, "max_latency_ms": 2.5},
                                                   "switch": {"runs": 1, "max_latency_ms": 999.9}})
        g = links65.gateway_summary(slices, {"a1-final-b002-cached_ip-switch"})
        self.assertFalse(g["sets_equal"])
        self.assertEqual(g["only_slow"], ["a1-final-b001-gateway-switch"])
        self.assertEqual(g["only_loss"], ["a1-final-b002-cached_ip-switch"])

    def test_resolver_summary_excludes_setup_and_late(self):
        run = "a1-final-b001-resolve_each_request-switch"
        recs = [{"type": "resolution", "purpose": "setup", "slot": None},
                {"type": "resolution", "purpose": "each_request", "slot": 0},
                {"type": "resolution", "purpose": "each_request", "slot": 1},
                {"type": "late_completion", "purpose": "abandoned", "slot": 1}]
        offsets = {(run, "probe"): {0: 5, 1: 15}}
        static = "a1-final-b001-resolve_each_request-static"
        r = links65.resolver_summary({(run, "probe"): recs, (static, "probe"): recs}, offsets, (10, 30))
        d = r["resolve_each_request"]["probe"]
        self.assertEqual(d["calls_all_slots"], 2)
        self.assertEqual(d["calls_in_window"], 1)
        self.assertEqual(d["records_by_kind"], {"resolution/setup": 1, "resolution/each_request": 2,
                                                "late_completion/abandoned": 1})
        self.assertEqual(list(r), ["resolve_each_request"])


class StoredJsonTest(unittest.TestCase):
    def test_check_against_stored(self):
        root = Path(os.environ.get("A1_ROOT", "."))
        need = {k: os.environ.get(k) for k in ("A1_FULL_PDF", "A1_SFEDU_PDF", "A1_REPO")}
        if not all(need.values()):
            self.skipTest("A1_FULL_PDF, A1_SFEDU_PDF or A1_REPO is not set")
        for k, v in need.items():
            if not (root / v).exists():
                self.skipTest("%s is absent: %s" % (k, v))
        try:
            import pymupdf  # noqa: F401
        except ImportError:
            try:
                import fitz  # noqa: F401
            except ImportError:
                self.skipTest("PyMuPDF is not installed")
        try:
            subprocess.run(["git", "--version"], capture_output=True, check=True)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("git is not available")
        stored = HERE / "links65.json"
        if not stored.exists():
            self.skipTest("links65.json is absent")
        args = ["--root", str(root), "--pdf", "full=" + need["A1_FULL_PDF"],
                "--pdf", "sfedu=" + need["A1_SFEDU_PDF"], "--repo", need["A1_REPO"],
                "--ref", "main=727989b7", "--ref", "branch=9639bfb", "--evidence-rev", "9639bfb",
                "--check", str(stored)]
        with redirect_stdout(io.StringIO()):
            rc = links65.main(args)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
