"""Artificial native preparation fixtures only; no target/traffic/GT activity."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import corporate_train as training
from enterprise_context import NativeOutcomeHistory, assess_native_outcomes
from test_r07_native_outcomes import fact, ORIGIN
from test_corporate_train import fixture as training_fixture, write

SOURCE = Path(__file__).parents[1]/"deployment/native-state-sensor/prepare_windows.py"
SPEC = importlib.util.spec_from_file_location("tested_native_prepare_windows", SOURCE)
prep = importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(prep)


def inputs(root, *, dmz_received=6., internal_received=7.):
    root = Path(root).resolve()
    profile = json.loads((SOURCE.parents[2]/"config/enterprise_profile_native_collection_v1.json").read_text(encoding="utf-8"))
    profile_path = root/"profile-input.json";profile_sha = write(profile_path, profile)
    common = {"source_asset_id": "DMZ", "target_asset_id": "INTERNAL", "connection_id": "native-connection", "auth_session_id": "native-logon"}
    observations = {
        "DMZ": [fact("dmz-exec", "execution_context"), fact("dmz-discovery", "discovery_action", time=.2),
                fact("dmz-connect", "remote_connection", time=.3, **common), fact("dmz-collection", "collection_action", time=.4)],
        "INTERNAL": [fact("internal-auth", "remote_authentication", asset="INTERNAL", source="auth", time=.31,
                         session="target-logon", process="target-worker", execution_unit="lab02-data-agent.service", **common),
                     fact("internal-open", "remote_session_open", asset="INTERNAL", source="auth", time=.32,
                         session="target-logon", process="target-worker", execution_unit="lab02-data-agent.service", **common),
                     fact("internal-exec", "execution_context", asset="INTERNAL", time=.30, session="target-logon", process="target-worker"),
                     fact("internal-discovery", "discovery_action", asset="INTERNAL", time=.4, session="target-logon", process="target-worker")]}
    collectors = []
    for asset, rows in observations.items():
        directory = root/asset.lower();directory.mkdir()
        captures = []
        for source in sorted({row["source"] for row in rows}):
            subset = [row for row in rows if row["source"] == source]
            name = asset.lower()+"-"+source+".native.jsonl"
            raw = b"".join((json.dumps(row)+"\n").encode() for row in subset);(directory/name).write_bytes(raw)
            captures.append({"sensor_id": subset[0]["sensor_id"], "asset_id": asset, "source": source,
                             "path": name, "sha256": training.sha(raw), "captured_at_epoch": ORIGIN+5.})
        collector = {"schema_version": 1, "collector_id": "lab02-target-native-collector", "run_start_epoch": ORIGIN, "captures": captures}
        provenance = b"".join((json.dumps({"event_id": row["event_id"], "proof": "artificial unit fixture"})+"\n").encode() for row in rows)
        (directory/"provenance.jsonl").write_bytes(provenance)
        raw_sha = training.sha(("artificial-raw-capture-"+asset).encode())
        received = ORIGIN+(dmz_received if asset == "DMZ" else internal_received)
        conversion = {"schema_version": 1, "raw_capture_sha256": raw_sha, "include_collection": True,
                      "limitation": "Artificial unit fixture; not measured capture.", "provenance_sha256": training.sha(provenance),
                      "converter_source_sha256": {name: "a"*64 for name in ("collector.py", "contract.py", "evidence.py")},
                      "raw_clock_calibration": {"method": "reference-bracketed-native-clock", "asset_id": asset,
                        "boot_id": rows[0]["boot_id"], "samples": [{"reference_before_epoch": ORIGIN, "reference_after_epoch": ORIGIN+.1},
                                                                  {"reference_before_epoch": ORIGIN+4, "reference_after_epoch": ORIGIN+4.1}]}}
        details = {name: {"reference_before_epoch": received-.4, "reference_received_epoch": received-.1,
                   "qpc_duration_ns": 1, "sha256": raw_sha if name == "raw-capture.json" else training.sha((asset+name).encode()), "bytes": 1}
                   for name in prep.RAW_NAMES}
        receipt = {"schema_version": 1, "asset_id": asset, "raw_manifest_sha256": raw_sha,
                   "reference_before_epoch": received-.5, "reference_received_epoch": received,
                   "metadata_reference_received_epoch": received-.45, "qpc_duration_ns": 1,
                   "receipt_kind": "first_complete_operator_raw_acquisition", "files": details,
                   "not_controller_response_or_capture_end": True}
        collectors.append({"collector": str(directory/"collector.json"), "collector_sha256": write(directory/"collector.json", collector),
                           "conversion": str(directory/"conversion.json"), "conversion_sha256": write(directory/"conversion.json", conversion),
                           "receipt": str(directory/"receipt.json"), "receipt_sha256": write(directory/"receipt.json", receipt)})
    index = {"schema_version": 1, "kind": "independently_pinned_native_preparation_inputs", "profile": str(profile_path), "profile_sha256": profile_sha,
             "collectors": collectors}
    path = root/"input-index.json"
    return path, write(path, index), index


class NativePreparationTests(unittest.TestCase):
    def test_self_contained_admission_uses_actual_raw_receipts_and_unmodified_facts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, index = inputs(root);output = root/"prepared"
            result = prep.prepare(path, pin, output)
            self.assertEqual(result["events"], 8)
            windows, profile, snapshot, manifest = prep.load_prepared(output, result["manifest_sha256"], expected_inventory=result["payload_artifacts"])
            receipts = {event["event_id"]: event["received_s"] for row in windows for event in row["events"]}
            self.assertEqual({receipts[key] for key in receipts if key.startswith("dmz-")}, {6.})
            self.assertEqual({receipts[key] for key in receipts if key.startswith("internal-")}, {7.})
            for row in windows:
                self.assertTrue(row["correlation"]["entity_verified"])
                self.assertEqual(row["correlation"]["entity_scope"], "session")
                for event in row["events"]:
                    self.assertFalse(event["source_context"]["identity_verified"])
                    self.assertFalse(event["source_context"]["approved_ticket_active"])
                    self.assertEqual(event["source_context"]["principal_type"], "unknown")
            original = {capture["sha256"] for entry in index["collectors"] for capture in json.loads(Path(entry["collector"]).read_bytes())["captures"]}
            actual = {digest for name, digest in result["payload_artifacts"].items() if name.endswith(".native.jsonl")}
            self.assertEqual(actual, original)
            history = NativeOutcomeHistory(profile, snapshot)
            for row in sorted(windows, key=history.received_cutoff):history.observe(row)
            target = next(row for row in windows if any(event["operation"] == "remote_session_open" for event in row["events"]))
            self.assertTrue(assess_native_outcomes(target, 4, profile, snapshot, set(), history=history)["applicable"])

    def test_future_delivered_connection_cannot_support_earlier_target_session(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, _ = inputs(root, dmz_received=8., internal_received=7.)
            result = prep.prepare(path, pin, root/"prepared");windows, profile, snapshot, _ = prep.load_prepared(root/"prepared", result["manifest_sha256"])
            target = next(row for row in windows if any(event["operation"] == "remote_session_open" for event in row["events"]))
            history = NativeOutcomeHistory(profile, snapshot)
            history.observe(target)
            rejected = assess_native_outcomes(target, 4, profile, snapshot, set(), history=history)
            self.assertFalse(rejected["applicable"])
            self.assertIn("missing_native_remote_connection", rejected["reasons"])

    def test_changed_fact_or_missing_actual_receipt_refuses_without_output(self):
        for mode in ("fact", "receipt", "future-clock", "wrong-raw-pin"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve();path, _, index = inputs(root);entry = index["collectors"][0]
                if mode == "fact":next((root/"dmz").glob("*.native.jsonl")).write_bytes(b"changed")
                elif mode == "receipt":Path(entry["receipt"]).unlink()
                elif mode == "future-clock":
                    data = json.loads(Path(entry["conversion"]).read_bytes());data["raw_clock_calibration"]["samples"][-1]["reference_after_epoch"] = ORIGIN+100
                    entry["conversion_sha256"] = write(Path(entry["conversion"]), data)
                else:
                    data = json.loads(Path(entry["receipt"]).read_bytes());data["raw_manifest_sha256"] = "f"*64
                    entry["receipt_sha256"] = write(Path(entry["receipt"]), data)
                pin = write(path, index)
                with self.assertRaises((ValueError, FileNotFoundError)):prep.prepare(path, pin, root/"prepared")
                self.assertFalse((root/"prepared").exists())

    def test_manifest_flag_cannot_replace_admission_or_changed_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, _ = inputs(root);result = prep.prepare(path, pin, root/"prepared")
            output = root/"prepared";manifest_path = output/"manifest.json";manifest = json.loads(manifest_path.read_bytes())
            window_path = output/"windows.jsonl";rows = [json.loads(line) for line in window_path.read_bytes().splitlines()]
            rows[0]["events"][0]["received_s"] += .1
            window_path.write_bytes(b"".join((json.dumps(row)+"\n").encode() for row in rows))
            manifest["files_sha256"]["windows.jsonl"] = training.sha(window_path.read_bytes())
            changed_pin = write(manifest_path, manifest)
            with self.assertRaisesRegex(ValueError, "first receipts"):
                prep.load_prepared(output, changed_pin)
            with self.assertRaisesRegex(ValueError, "reserved cohort inventory"):
                prep.load_prepared(output, changed_pin, expected_inventory=result["payload_artifacts"])

    def test_trainer_accepts_only_complete_pinned_native_inventory_and_rechecks_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();path, pin, _ = inputs(root);output = root/"prepared";result = prep.prepare(path, pin, output)
            manifest = json.loads((output/"manifest.json").read_bytes())
            entry = {"capture_id": "native-unit-capture", "partition": "train", "prepared_manifest": str(output/"manifest.json"),
                     "prepared_manifest_sha256": result["manifest_sha256"], "windows": str(output/"windows.jsonl"), "windows_sha256": result["windows_sha256"],
                     "groups": {"capture": [row["manifest_sha256"] for row in manifest["captures"]]}, "payload_artifacts": result["payload_artifacts"]}
            with patch.object(training, "_native_preparer", return_value=prep), patch.object(prep, "admit_native_windows", wraps=prep.admit_native_windows) as admission:
                rows, _ = training.load_observations(entry)
            self.assertGreaterEqual(admission.call_count, 2)
            self.assertEqual(sum(len(row["events"]) for row in rows), 8)
            missing = copy.deepcopy(entry);missing.pop("payload_artifacts")
            with self.assertRaisesRegex(ValueError, "reserved complete payload"):training.load_observations(missing)
            modified = copy.deepcopy(entry);modified["payload_artifacts"]["profile.json"] = "f"*64
            with self.assertRaisesRegex(ValueError, "reserved cohort inventory"):training.load_observations(modified)

    def test_test_payload_digest_copy_is_denied_before_training_annotation_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();cohort, _, index = training_fixture(root)
            held = index["entries"][-1]
            held["payload_artifacts"] = {"profile.json": "a"*64, "collector.json": "b"*64,
                "windows.jsonl": held["windows_sha256"], "target.native.jsonl": training.sha(b"held-out native body")}
            alias = root/"copied-native.jsonl";alias.write_bytes(b"held-out native body")
            source = index["entries"][0];labels = json.loads(Path(source["labels"]).read_bytes())
            labels["annotation_sources"]["unit-evidence"].update(path=str(alias), sha256=held["payload_artifacts"]["target.native.jsonl"])
            source["labels_sha256"] = write(Path(source["labels"]), labels);index_pin = write(cohort, index)
            original = training._read
            def track(path, *args, **kwargs):
                self.assertNotEqual(Path(path), alias)
                return original(path, *args, **kwargs)
            with patch.object(training, "_read", side_effect=track), self.assertRaisesRegex(ValueError, "reserved cohort/test"):
                training.fit(cohort, index_pin, root/"candidate")


if __name__ == "__main__":unittest.main()
