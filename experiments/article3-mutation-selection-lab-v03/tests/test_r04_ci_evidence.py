"""The CI evidence tool: safe download (review of c57d6a0, items 1–3), every paired contrast (4), partial data (5)."""
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))

import r04_ci_evidence as ev  # noqa: E402

PILOT = LAB / "results" / "r04" / "pilot02_eps0.0"
RUN = {"id": 42402502702, "status": "completed", "conclusion": "success", "run_attempt": 2, "head_branch": "ci/x",
       "head_sha": "deadbeef", "run_started_at": "2026-11-07T18:41:09Z"}
ARTS = [{"name": "lab03-main-eps0-evidence-42402502702-2", "expired": False, "archive_download_url": "https://api.github.com/a/2"},
        {"name": "lab03-main-eps0-evidence-42402502702-1", "expired": False, "archive_download_url": "https://api.github.com/a/1"},
        {"name": "lab03-main-eps0-frozen-42402502702-2", "expired": False, "archive_download_url": "https://api.github.com/a/3"}]


def archive(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return buf.getvalue()


class FetchTests(unittest.TestCase):
    def stubs(self, calls, run=RUN, arts=ARTS):
        def api_json(url, token):
            calls.append(("api", url, token))
            return run if url.endswith(f"/runs/{run['id']}") else {"artifacts": arts}

        def resolve(url, token):
            calls.append(("resolve", url, token))
            return "https://storage.example/blob", None

        def get_bytes(url):
            calls.append(("download", url))
            return archive({"ci_status.json": "{}", "main_eps0/runs/new.json": "{}"})
        return dict(api_json=api_json, resolve=resolve, get_bytes=get_bytes)

    def test_selects_the_run_attempt_and_downloads_the_storage_url_without_the_token(self):
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            target = ev.fetch("42402502702", "secret", Path(tmp) / "ci", **self.stubs(calls))
            self.assertEqual(target, Path(tmp) / "ci" / "attempt_2")
            self.assertTrue((target / "main_eps0" / "runs" / "new.json").exists())
            self.assertTrue((target / "lab03-main-eps0-evidence-42402502702-2.zip").exists())
        kinds = [c[0] for c in calls]
        self.assertEqual(kinds, ["api", "api", "resolve", "download"])
        self.assertEqual(calls[2][1], "https://api.github.com/a/2")  # the attempt-2 artifact, not the last in the list
        self.assertEqual(calls[3], ("download", "https://storage.example/blob"))  # no token argument exists for the download

    def test_refuses_an_unfinished_run_and_a_previous_attempt_only(self):
        running = dict(RUN, status="in_progress", conclusion=None)
        with self.assertRaises(SystemExit):
            ev.select_artifact(running, ARTS)
        with self.assertRaises(SystemExit):  # attempt 2 finished but only the attempt-1 artifact exists
            ev.select_artifact(RUN, [a for a in ARTS if a["name"].endswith("-1")])
        self.assertEqual(ev.select_artifact(RUN, ARTS)["name"], "lab03-main-eps0-evidence-42402502702-2")
        self.assertEqual(ev.select_artifact(dict(RUN, conclusion="failure"), ARTS)["name"], "lab03-main-eps0-evidence-42402502702-2")
        expired = [dict(a, expired=True) if a["name"].endswith("-2") else a for a in ARTS]
        with self.assertRaises(SystemExit):
            ev.select_artifact(RUN, expired)

    def test_matrix_run_needs_the_arm_to_pick_one_of_several_evidence_artifacts(self):
        arms = [{"name": f"lab03-arm-{a}-evidence-42482307360-1", "expired": False, "archive_download_url": f"https://api.github.com/a/{a}"}
                for a in ("eps0.10", "eps0.25", "rho0.50", "q0doubt0.50")]
        run = dict(RUN, id=42482307360, run_attempt=1)
        with self.assertRaises(SystemExit):
            ev.select_artifact(run, arms)  # four candidates without an arm
        self.assertEqual(ev.select_artifact(run, arms, "rho0.50")["name"], "lab03-arm-rho0.50-evidence-42482307360-1")
        with self.assertRaises(SystemExit):
            ev.select_artifact(run, arms, "eps0.5")
        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            target = ev.fetch("42482307360", "secret", Path(tmp) / "ci", arm="eps0.25", **self.stubs(calls, run=run, arts=arms))
            self.assertEqual(target, Path(tmp) / "ci" / "attempt_1_eps0.25")
        self.assertEqual(calls[2][1], "https://api.github.com/a/eps0.25")

    def test_refuses_a_non_empty_target_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            stale = Path(tmp) / "ci" / "attempt_2" / "main_eps0" / "runs"
            stale.mkdir(parents=True)
            (stale / "old.json").write_text("{}", encoding="utf-8")
            with self.assertRaises(SystemExit):
                ev.fetch("42402502702", "secret", Path(tmp) / "ci", **self.stubs([]))
            self.assertTrue((stale / "old.json").exists())  # nothing was mixed in

    def test_redirect_handler_never_follows(self):
        handler = ev._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://storage.example/blob"))


class ReportTests(unittest.TestCase):
    def test_report_on_a_saved_pilot(self):
        text = ev.report(PILOT)
        self.assertIn("| PI_phase_minus_Prule | 3 | 0 | 7 | 0 | 10 | 3 | 0.300 (0.067–0.652) | совпадает |", text)
        self.assertIn("| PI_phase | 14 | 10 | 0 | 2 |", text)
        self.assertIn("| pi_phase | 98 | 266 | 98 | 0 (—) | 28 (benign_phase: 14; incomparable: 14) | 14 | 4 | 2 (pstate: 2) | 2 |", text)
        self.assertIn("План плеча: 2 фиксированных блоков без правила останова", text)  # the pilot protocol has no stopping rule
        self.assertNotIn("Зарегистрированный план при наблюдённой частоте", text)
        self.assertIn("Отчёт описательный", text)
        self.assertEqual(ev.find_series_dir(PILOT), PILOT)

    def test_all_seven_contrasts_and_partial_data_do_not_raise(self):
        pilot = json.loads((PILOT / "summary.json").read_text(encoding="utf-8"))
        rows = pilot["rows"][:28]  # an interrupted collection: one block, one defined pair, one discordant pair
        summary = {"rows": rows, "episodes": len(rows), "invalid_episodes": 0, "verification_issues": [], "goals": 20,
                   "by_policy": {"PI_phase": {"episodes": 4, "relevant": 2, "irrelevant": 0, "unverifiable": 1, "actions": {"aE": 4}}}}
        for key in ev.ALL_CONTRASTS:
            summary[key] = {"(1,0)": 0, "(0,1)": 0, "(1,1)": 0, "(0,0)": 0, "difference": 0}
        with tempfile.TemporaryDirectory() as tmp:
            series = Path(tmp) / "main_eps0"
            series.mkdir()
            (series / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
            text = ev.report(tmp)
        for key in ev.ALL_CONTRASTS:
            self.assertIn("| " + key.replace("paired_relevance_", "") + " |", text)
        self.assertIn("Сбор: файла collection_complete.json нет", text)
        self.assertIn("записи решений недоступны", text)
        self.assertIn("protocol.json недоступен", text)
        self.assertNotIn("Зарегистрированный план при наблюдённой частоте", text)

    def test_missing_series_dir_is_refused(self):
        with self.assertRaises(SystemExit):
            ev.find_series_dir(LAB / "tools")


if __name__ == "__main__":
    unittest.main()
