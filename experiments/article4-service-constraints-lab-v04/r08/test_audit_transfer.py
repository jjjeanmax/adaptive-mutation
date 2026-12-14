"""Synthetic unit fixtures only: no HTTP service or physical windows are run."""
from __future__ import annotations

import copy
import gzip
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

import audit_transfer as audit


OLD_BOOT = "00000000-0000-4000-8000-000000000001"
NEW_BOOT = "00000000-0000-4000-8000-000000000002"


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")


class TransferAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="r08-synthetic-audit-")
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / "repo"
        lab = self.repo / "experiments" / "article4-service-constraints-lab-v04"
        self.r08 = lab / "r08"
        self.source_path = self.r08 / "source_forecast.json"
        self.source_report_path = lab / "r07/analysis_final/cycle02/calibration/summary.json"
        self.identity_path = lab / "r07/analysis_final/summary.json"
        self.evidence = Path(self.tmp.name) / "synthetic-evidence"
        self.context = {"fixture": "synthetic-unit-fixture", "workers": 8,
                        "prefix_errors": {"kind": "integer_range", "minimum": 0, "maximum": 20}}
        self.observed_context = {"fixture": "synthetic-unit-fixture", "workers": 8, "prefix_errors": 0}
        self.source_table = {"a0": [2, 10.0, 100, 0.0], "aE": [3, 10.0, 100, 0.15],
                             "aS": [4, 10.0, 100, 0.18]}
        self.local_table = {a: [v[0], 20.0, v[2], v[3]] for a, v in self.source_table.items()}
        plan_path = lab / "r07/plan.json"
        write_json(plan_path, {"forecast_context": self.context})
        self.common = {"audit_passed": True, "raw_audit_passed": True, "raw_reconstruction_matches": True,
                       "analysis_sha256": "a" * 64, "raw_analysis_sha256": "b" * 64,
                       "plan_sha256": audit.sha256(plan_path), "protocol_sha256": "c" * 64,
                       "registration_sha256": "d" * 64, "source_sha256": {"analyze.py": "a" * 64},
                       "source_commit": "1" * 40}
        old_identity = {"boot_id": OLD_BOOT, "pid_namespace_inode": 12, "pid": 101, "start_ticks": 1000}
        write_json(self.source_report_path, {**self.common, "stage": "calibration", "cycle": 2,
                   "prospective_forecasts_from_raw": {"reference": self.source_table},
                   "frozen_forecast_sha256": "e" * 64,
                   "process_run_evidence": {"process_identity": old_identity}})
        write_json(self.identity_path, {**self.common, "stage": "all", "cycle": None,
                   "process_identities_by_stage": {"cycle02/calibration": old_identity}})
        write_json(self.source_path, {"source_commit": "2" * 40,
                   "source_analysis_path": "../r07/analysis_final/cycle02/calibration/summary.json",
                   "source_analysis_sha256": audit.sha256(self.source_report_path),
                   "source_identity_path": "../r07/analysis_final/summary.json",
                   "source_identity_sha256": audit.sha256(self.identity_path),
                   "source_boot_ids": [OLD_BOOT], "original_forecast_sha256": "e" * 64,
                   "forecasts": self.source_table, "forecast_context": self.context})
        self.rows, self.schedules = {}, {}
        for cycle in (1, 2):
            self.rows[cycle], self.schedules[cycle] = [], []
            for action in ("a0", "aE", "aS"):
                for dep in ("E", "S", "ES"):
                    for repeat in (0, 1):
                        index = len(self.rows[cycle])
                        spec = {"id": f"r07-c{cycle:02d}-qualification-{index:03d}",
                                "action": action, "dependency": dep, "repeat": repeat,
                                "cycle": cycle, "policy": "fixed", "load": "reference"}
                        self.schedules[cycle].append(spec)
                        self.rows[cycle].append({**spec, "valid_data": True, "validation_errors": [],
                            "X": [1, 5.0, 50.0, 0.0 if action == "a0" else 0.1],
                            "context_observed": copy.deepcopy(self.observed_context), "spent_errors": 0,
                            "forecast": self.local_table[action], "undefined_components": [False] * 4})
            self.publish_stage(cycle)
        self.full = {**self.common, "stage": "all", "cycle": None,
                     "assigned_lifecycle_fully_accounted": True,
                     "stage_status": {f"cycle{c:02d}/qualification":
                         {"planned": 18, "observed": 18, "status": "qualification_frozen"} for c in (1, 2)},
                     "process_identities_by_stage": {f"cycle{c:02d}/qualification":
                         {"boot_id": NEW_BOOT, "pid_namespace_inode": 13, "pid": 200 + c, "start_ticks": 2000 + c}
                         for c in (1, 2)},
                     "version_readmission_outcomes": {"primary_planned_histories": 2,
                         "strict_primary_positive_histories": 2, "assigned_lifecycle_fully_accounted": True,
                         "both_version_evaluations_complete": True,
                         "primary_histories": {family + "|challenge|readmit": {"strict_primary_positive": True}
                                               for family in ("E_more", "S_more")}}}
        self.publish_full()
        self.environment = {"host": {"boot_id": NEW_BOOT}, "source_boot_ids": [OLD_BOOT],
                            "separate_boot_observed": True,
                            "github": {"actions": "true", "runner_environment": "github-hosted", "run_attempt": "1"}}
        write_json(self.evidence / "environment.json", self.environment)

    def publish_full(self):
        write_json(self.evidence / "analysis_final/summary.json", self.full)

    def publish_stage(self, cycle):
        """Produce explicit synthetic evidence, never measured observations."""
        raw_dir = self.evidence / "data" / f"cycle{cycle:02d}" / "qualification"
        analysis_dir = self.evidence / "analysis_final" / f"cycle{cycle:02d}" / "qualification"
        raw_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = raw_dir / "run_manifest.json"
        write_json(manifest_path, {"stage": "qualification", "cycle": cycle, "run_status": "completed",
                                  "completed_episodes": 18, "schedule": self.schedules[cycle]})
        frozen_path = raw_dir.parent / "forecasts.json"
        write_json(frozen_path, {"by_load": {"reference": self.local_table}, "context": self.context})
        raw_hashes = {}
        for row in self.rows[cycle]:
            index = int(row["id"].rsplit("-", 1)[1])
            row["undefined_components"] = [x is None for x in row["X"]]
            raw = {key: copy.deepcopy(row.get(key))
                   for key in ("id", "action", "X", "context_observed", "spent_errors", "forecast")}
            raw["spec"] = self.schedules[cycle][index]
            raw_path = raw_dir / f"episode-{index:03d}.json.gz"
            raw_path.write_bytes(gzip.compress(json.dumps(raw, allow_nan=False).encode(), mtime=0))
            raw_hashes[raw_path.name] = audit.sha256(raw_path)
        qualified, details = {}, {}
        for action in ("a0", "aE", "aS"):
            group = [r for r in self.rows[cycle] if r["action"] == action]
            # Test fixtures use e=0 and a fixed context; this is a fixture oracle.
            count = sum(json.dumps(r.get("context_observed"), sort_keys=True)
                        == json.dumps(self.observed_context, sort_keys=True)
                        and all(x is not None and x <= u for x, u in zip(r["X"], self.local_table[action]))
                        for r in group)
            qualified[action] = count == 6
            details[action] = {"observations": 6, "passed_count": count}
        report = {**self.common, "stage": "qualification", "cycle": cycle, "windows": 18,
                  "stage_manifest_sha256": audit.sha256(manifest_path), "episode_sha256": raw_hashes,
                  "forecast_sha256": audit.sha256(frozen_path),
                  "qualification_recomputed": {"V_qualified": qualified, "by_action": details}}
        write_json(analysis_dir / "summary.json", report)
        write_json(analysis_dir / "episodes.json", self.rows[cycle])

    def run_audit(self):
        return audit.audit_transfer(self.evidence, self.source_path, repository_root=self.repo)

    def test_complete_primary_and_secondary_are_separate(self):
        result = self.run_audit()
        self.assertTrue(result["audit_passed"])
        self.assertEqual(result["primary_transfer"]["fixed_source_transfer"]["passed_windows"], 18)
        self.assertEqual(result["primary_transfer"]["planned_windows"], 18)
        self.assertEqual(len(result["primary_transfer"]["evidence"]["raw_episodes"]), 18)
        self.assertEqual(result["functional_readmission"]["strict_positive_histories"], 2)
        self.assertEqual(result["new_physical_windows_created"], 0)

    def test_missing_and_duplicate_rows_are_rejected(self):
        path = self.evidence / "analysis_final/cycle01/qualification/episodes.json"
        for damaged in (self.rows[1][:-1], self.rows[1][:-1] + [self.rows[1][0]]):
            with self.subTest(length=len(damaged)):
                write_json(path, damaged)
                with self.assertRaises(audit.AuditError):
                    self.run_audit()

    def test_action_and_dependency_swaps_are_rejected(self):
        path = self.evidence / "analysis_final/cycle01/qualification/episodes.json"
        for field, a, b in (("action", 0, 6), ("dependency", 0, 2)):
            with self.subTest(field=field):
                rows = copy.deepcopy(self.rows[1])
                rows[a][field], rows[b][field] = rows[b][field], rows[a][field]
                write_json(path, rows)
                with self.assertRaisesRegex(audit.AuditError, "assigned " + field):
                    self.run_audit()

    def test_source_exceedance_does_not_invalidate_local_qualification(self):
        self.rows[1][6]["X"][1] = 10.000000000001
        self.publish_stage(1)
        stage = self.run_audit()["primary_transfer"]
        self.assertFalse(stage["fixed_source_transfer"]["all_actions_qualified"])
        self.assertEqual(stage["fixed_source_transfer"]["passed_windows"], 17)
        self.assertTrue(stage["local_qualification"]["all_actions_qualified"])
        self.assertIn("not independent", stage["local_qualification"]["interpretation"])

    def test_equality_with_frozen_bound_passes(self):
        self.rows[1][6]["X"] = copy.deepcopy(self.source_table["aE"])
        self.publish_stage(1)
        check = self.run_audit()["primary_transfer"]["fixed_source_transfer"]["checks"][6]
        self.assertTrue(check["passed"])
        self.assertEqual(check["numeric_exceedance_components"], [False] * 4)

    def test_undefined_is_preserved_and_not_called_numeric_exceedance(self):
        self.rows[1][6]["X"][3] = None
        self.publish_stage(1)
        stage = self.run_audit()["primary_transfer"]["fixed_source_transfer"]
        check = stage["checks"][6]
        self.assertFalse(check["passed"])
        self.assertTrue(check["context_match"])
        self.assertTrue(check["undefined_components"][3])
        self.assertIsNone(check["numeric_exceedance_components"][3])
        self.assertEqual(stage["by_action"]["aE"]["undefined_windows"], 1)
        self.assertEqual(stage["by_action"]["aE"]["numeric_exceedance_windows"], 0)

    def test_missing_context_and_missing_context_key_are_not_comparable(self):
        for observed in (None, {"fixture": "synthetic-unit-fixture", "prefix_errors": 0}):
            with self.subTest(observed=observed):
                self.rows[1][6]["context_observed"] = observed
                self.rows[1][6]["X"][1] = 11.0
                self.publish_stage(1)
                check = self.run_audit()["primary_transfer"]["fixed_source_transfer"]["checks"][6]
                self.assertFalse(check["context_match"])
                self.assertFalse(check["passed"])
                self.assertTrue(check["numeric_exceedance_components"][1])
                self.assertEqual(check["comparable_exceedance_components"], [None] * 4)

    def test_context_types_and_prefix_domain_are_strict(self):
        for observed in ({**self.observed_context, "workers": 8.0},
                         {**self.observed_context, "prefix_errors": True},
                         {**self.observed_context, "prefix_errors": 21},
                         {**self.observed_context, "unexpected": 1}):
            with self.subTest(observed=observed):
                self.assertFalse(audit.compare_context(self.context, observed)["match"])
        self.assertTrue(audit.compare_context(self.context, {**self.observed_context, "prefix_errors": 20})["match"])

    def test_q2_never_replaces_primary_result(self):
        self.rows[2][6]["X"][1] = 11.0
        self.publish_stage(2)
        result = self.run_audit()
        self.assertEqual(result["primary_transfer"]["fixed_source_transfer"]["passed_windows"], 18)
        self.assertEqual(result["secondary_transfer"]["fixed_source_transfer"]["passed_windows"], 17)
        self.assertEqual(result["primary_transfer"]["planned_windows"], 18)

    def test_terminal_before_q1_is_not_observed_not_false(self):
        for cycle in (1, 2):
            shutil.rmtree(self.evidence / "data" / f"cycle{cycle:02d}" / "qualification")
            shutil.rmtree(self.evidence / "analysis_final" / f"cycle{cycle:02d}" / "qualification")
            self.full["stage_status"][f"cycle{cycle:02d}/qualification"].update(
                observed=0, status="not_started_due_to_terminal_calibration" if cycle == 1
                else "not_started_due_to_terminal_parent_calibration")
        functional = self.full["version_readmission_outcomes"]
        functional.update(both_version_evaluations_complete=False, strict_primary_positive_histories=0)
        for history in functional["primary_histories"].values():
            history["strict_primary_positive"] = False
        self.publish_full()
        result = self.run_audit()
        self.assertEqual(result["primary_transfer"]["status"], "not_observed")
        self.assertEqual(result["primary_transfer"]["planned_windows"], 18)
        self.assertIsNone(result["primary_transfer"]["fixed_source_transfer"])
        self.assertIsNone(result["primary_transfer"]["all_actions_qualified"])

    def test_missing_stage_without_terminal_status_is_error(self):
        shutil.rmtree(self.evidence / "analysis_final/cycle01/qualification")
        with self.assertRaises(audit.AuditError):
            self.run_audit()

    def test_raw_hash_and_derived_value_tampering_are_errors(self):
        raw = self.evidence / "data/cycle01/qualification/episode-000.json.gz"
        original = raw.read_bytes()
        raw.write_bytes(original + b"changed")
        with self.assertRaisesRegex(audit.AuditError, "raw episode hash"):
            self.run_audit()
        raw.write_bytes(original)
        self.rows[1][0]["X"][1] = 6.0
        write_json(self.evidence / "analysis_final/cycle01/qualification/episodes.json", self.rows[1])
        with self.assertRaisesRegex(audit.AuditError, "differs from raw X"):
            self.run_audit()

    def test_source_hash_and_source_table_tampering_are_errors(self):
        original = self.source_report_path.read_bytes()
        self.source_report_path.write_bytes(original + b" ")
        with self.assertRaisesRegex(audit.AuditError, "source analysis hash"):
            self.run_audit()
        self.source_report_path.write_bytes(original)
        source = audit.load_json(self.source_path)
        source["forecasts"]["aE"][1] += 0.000001
        write_json(self.source_path, source)
        with self.assertRaisesRegex(audit.AuditError, "no rounding or refitting"):
            self.run_audit()

    def test_unaudited_input_is_rejected(self):
        self.full["raw_audit_passed"] = False
        self.publish_full()
        with self.assertRaisesRegex(audit.AuditError, "independent audit missing or failed"):
            self.run_audit()

    def test_same_kernel_and_false_environment_binding_are_rejected(self):
        for identity in self.full["process_identities_by_stage"].values():
            identity["boot_id"] = OLD_BOOT
        self.publish_full()
        with self.assertRaisesRegex(audit.AuditError, "share a recorded kernel"):
            self.run_audit()
        for identity in self.full["process_identities_by_stage"].values():
            identity["boot_id"] = NEW_BOOT
        self.publish_full()
        self.environment["host"]["boot_id"] = OLD_BOOT
        write_json(self.evidence / "environment.json", self.environment)
        with self.assertRaisesRegex(audit.AuditError, "environment boot identity differs"):
            self.run_audit()

    def test_negative_functional_endpoint_is_a_valid_outcome(self):
        functional = self.full["version_readmission_outcomes"]
        functional["strict_primary_positive_histories"] = 1
        functional["primary_histories"]["S_more|challenge|readmit"]["strict_primary_positive"] = False
        self.publish_full()
        result = self.run_audit()
        self.assertTrue(result["audit_passed"])
        self.assertEqual(result["functional_readmission"]["strict_positive_histories"], 1)

    def test_cli_writes_new_file_only(self):
        out = self.evidence / "supplementary.json"
        with patch.object(audit, "HERE", self.r08):
            self.assertEqual(audit.main(["--evidence", str(self.evidence),
                                        "--source-forecast", str(self.source_path), "--out", str(out)]), 0)
            self.assertTrue(audit.load_json(out)["audit_passed"])
            with self.assertRaises(FileExistsError):
                audit.main(["--evidence", str(self.evidence), "--source-forecast", str(self.source_path), "--out", str(out)])
        with self.assertRaises(audit.AuditError):
            audit.main(["--evidence", str(self.evidence), "--out", str(self.evidence / "data" / "do-not-write.json")])


if __name__ == "__main__":
    unittest.main()
