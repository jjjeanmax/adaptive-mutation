"""Measured batch adapter fixtures; no SSH, learner fit or real capture access."""
import base64
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import uuid

SOURCE = Path(__file__).resolve().parents[1] / "deployment/corporate-services/prepare_measured_windows.py"
sys.path.insert(0, str(SOURCE.parent))
SPEC = importlib.util.spec_from_file_location("measured_windows_adapter", SOURCE)
adapter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adapter)
capture = adapter.capture


def sample():
    return {"send_wall_ns": 100_700_000_000, "receive_wall_ns": 100_900_000_000,
            "send_monotonic_ns": 200_700_000_000, "receive_monotonic_ns": 200_900_000_000,
            "target_wall_ns": 100_800_000_000, "target_monotonic_ns": 200_800_000_000}


def fixture(root, *, start=100.0, bindings=True):
    requests = [str(uuid.uuid4()) for _ in range(3)]
    session = str(uuid.uuid4())
    api, enrichment = [], []
    for index, route in enumerate(("/api/session", "/api/login", "/api/items")):
        when = start + index / 4
        api.append({"time": when, "remote_addr": "10.10.10.10", "sensor_id": "internal-api",
                    "host": "api-backend.lab.test", "request_id": requests[index], "uri": route,
                    "request_method": "POST" if index == 1 else "GET", "status": 200,
                    "body_bytes_sent": 25, "request_time": .01, "http_x_forwarded_for": "10.10.20.10"})
        binding = {"verified": True, "authority": "application", "namespace": "lab.test",
                   "valid_from_epoch": when, "valid_until_epoch": when + .02,
                   "selector": {"sensor_id": "internal-api", "request_id": requests[index]}}
        if index:
            binding.update(principal_id="alice", source_context={"identity_verified": True})
        else:
            binding.update(entity_kind="server_session", issuer_sensor_id="internal-api", server_session_id=session)
        enrichment.append(binding)
    iam = [{"timestamp": start + .25, "sensor_id": "internal-api", "request_id": requests[1],
            "session_id": str(uuid.uuid4()), "principal_id": "alice", "operation": "auth_attempt", "result": "success"}]
    identity = {"unit": capture.UNIT, "pid": 1234, "process_start_ticks": 10000, "uid": 997,
                "boot_id": str(uuid.uuid4()), "hostname": "INTERNAL", "management_ip": capture.TARGET,
                "management_mac": capture.MAC, "management_interface": "mgmt", "source_sha256": capture.API_SHA256}
    files = {}
    for name, rows in (("api-access.jsonl", api), ("iam-observations.jsonl", iam), ("api-bindings.jsonl", enrichment)):
        if name == "api-bindings.jsonl" and not bindings:
            files[name] = {"category": capture.FILES[name], "availability": "not_created", "source_path": capture.LOG_DIRECTORY + "/" + name}
            continue
        raw = b"".join((json.dumps(row) + "\n").encode() for row in rows)
        _, metadata = capture.complete_prefix(name, raw)
        files[name] = {**metadata, "category": capture.FILES[name], "availability": "present",
                       "source_path": capture.LOG_DIRECTORY + "/" + name, "prefix_base64": base64.b64encode(raw).decode(),
                       "read_started": {"wall_ns": 101_000_000_000, "monotonic_ns": 201_000_000_000},
                       "read_finished": {"wall_ns": 101_100_000_000, "monotonic_ns": 201_100_000_000},
                       "source_stat": {"device": 1, "inode": 100, "uid": 997, "mode": "0600", "size_at_open": len(raw),
                                       "size_after_read": len(raw), "mtime_ns_at_open": 100_000_000_000}}
    timing = {"send_wall_ns": 101_000_000_000, "send_monotonic_ns": 201_000_000_000,
              "receive_wall_ns": 102_000_000_000, "receive_monotonic_ns": 202_000_000_000}
    reply = {"schema_version": 1, "producer": identity, "files": files,
             "target_clock": "NTPSynchronized=no", "target_finished": {"wall_ns": 101_100_000_000, "monotonic_ns": 201_100_000_000}}
    clock = capture.clock_estimate([sample() for _ in range(6)])
    pins = {capture.SOC: "SHA256:" + "A" * 43, capture.TARGET: "SHA256:" + "B" * 43}
    sha = capture.write_snapshot(root, reply, timing, clock, pins)
    return sha


def revise(root, edit):
    path = root / "manifest.json"
    value = json.loads(path.read_text())
    edit(value)
    raw = (json.dumps(value, indent=2) + "\n").encode()
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


class MeasuredWindowTests(unittest.TestCase):
    def test_measured_upper_receipt_preserves_occurrence_epochs_and_separate_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            source, output = parent / "capture", parent / "prepared"
            sha = fixture(source)
            result = adapter.prepare(source, sha, output, trusted_proxy=adapter.PROXY)
            events = [json.loads(line) for line in (output / "events.jsonl").read_text().splitlines()]
            windows = [json.loads(line) for line in (output / "windows.jsonl").read_text().splitlines()]
            self.assertEqual(result["events"], 4)
            self.assertEqual(sorted(event["occurred_epoch"] for event in events), [100, 100.25, 100.25, 100.5])
            for event in events:
                self.assertAlmostEqual(event["received_s"], 2.1)
                self.assertNotAlmostEqual(event["received_s"] - event["occurred_s"], .05)
                self.assertEqual(event["source_context"], {})
                self.assertFalse({"ground_truth", "q_true", "scenario", "password"} & set(event))
            self.assertEqual(len(windows), 2)
            self.assertTrue(all(not window["correlation"]["ambiguous"] for window in windows))
            self.assertEqual(len(json.loads((output / "identity-enrichment.json").read_text())["bindings"]), 3)
            prepared = json.loads((output / "manifest.json").read_text())
            self.assertEqual(prepared["capture_manifest_sha256"], sha)
            self.assertAlmostEqual(prepared["receipt"]["point_target_epoch"], 102)
            self.assertEqual(prepared["receipt"]["interval_target_epoch"], [101.9, 102.1])
            self.assertIn("not_online", prepared["kind"])

    def test_tampered_raw_or_manifest_never_creates_output(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            source, output = parent / "capture", parent / "prepared"
            sha = fixture(source)
            with self.assertRaisesRegex(ValueError, "manifest digest"):
                adapter.prepare(source, "0" * 64, output, trusted_proxy=adapter.PROXY)
            path = source / "observations/api-access.jsonl"
            path.write_bytes(path.read_bytes().replace(b"200", b"201", 1))
            with self.assertRaisesRegex(ValueError, "Raw capture digest"):
                adapter.prepare(source, sha, output, trusted_proxy=adapter.PROXY)
            self.assertFalse(output.exists())

    def test_enrolled_manifest_cannot_retarget_paths_role_or_unknown_files(self):
        for change in ("path", "role", "extra", "source_revision"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                parent = Path(directory).resolve()
                source, output = parent / "capture", parent / "prepared"
                sha = fixture(source)
                if change == "extra":
                    (source / "observations/unknown.jsonl").write_text("{}\n")
                else:
                    def edit(value):
                        if change == "path":value["files"]["api-access.jsonl"]["relative_path"] = "../../secret.jsonl"
                        elif change == "role":value["producer"]["hostname"] = "DMZ"
                        else:value["capture_source_sha256"] = "0" * 64
                    sha = revise(source, edit)
                with self.assertRaises(ValueError):
                    adapter.prepare(source, sha, output, trusted_proxy=adapter.PROXY)
                self.assertFalse(output.exists())

    def test_future_observations_or_negative_receipt_are_not_clamped(self):
        for future in (False, True):
            with self.subTest(future=future), tempfile.TemporaryDirectory() as directory:
                parent = Path(directory).resolve()
                source, output = parent / "capture", parent / "prepared"
                sha = fixture(source, start=105 if future else 100)
                if not future:
                    sha = revise(source, lambda value: value["operator_timing"].update(receive_wall_ns=-1))
                with self.assertRaises(ValueError):
                    adapter.prepare(source, sha, output, trusted_proxy=adapter.PROXY)
                self.assertFalse(output.exists())

    def test_symlinked_raw_file_is_refused_even_when_its_bytes_match(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            source, output = parent / "capture", parent / "prepared"
            sha = fixture(source)
            path = source / "observations/api-access.jsonl"
            retained = parent / "same-bytes.jsonl"
            path.rename(retained)
            try:
                os.symlink(retained, path)
            except OSError:
                self.skipTest("This Windows account cannot create the bounded fixture symlink")
            with self.assertRaisesRegex(ValueError, "canonical"):
                adapter.prepare(source, sha, output, trusted_proxy=adapter.PROXY)
            self.assertFalse(output.exists())

    def test_clock_estimate_mismatch_step_and_implicit_proxy_are_refused(self):
        for change in ("estimate", "step", "proxy"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                parent = Path(directory).resolve()
                source, output = parent / "capture", parent / "prepared"
                sha = fixture(source)
                if change != "proxy":
                    def edit(value):
                        if change == "estimate":value["clock_estimate"]["target_minus_operator_s"] = 9
                        else:value["operator_timing"]["receive_wall_ns"] += 1_000_000_000
                    sha = revise(source, edit)
                with self.assertRaises(ValueError):
                    adapter.prepare(source, sha, output, trusted_proxy="0.0.0.0/0" if change == "proxy" else adapter.PROXY)
                self.assertFalse(output.exists())

    def test_event_ids_do_not_depend_on_operator_capture_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            source = parent / "capture"
            sha = fixture(source)
            shutil.copytree(source, parent / "relocated")
            for name in ("capture", "relocated"):
                adapter.prepare(parent / name, sha, parent / (name + "-prepared"), trusted_proxy=adapter.PROXY)
            first = (parent / "capture-prepared/events.jsonl").read_bytes()
            second = (parent / "relocated-prepared/events.jsonl").read_bytes()
            self.assertEqual(first, second)
            _, _, rows, _ = adapter.load_capture(source, sha)
            existing_ids = {event["event_id"] for event in adapter.observed_events(rows)}
            appended = copy.deepcopy(rows["api-access.jsonl"][-1])
            appended.update(request_id=str(uuid.uuid4()), time=101.0, uri="/api/items/2")
            rows["api-access.jsonl"].append(appended)
            after_append = {event["event_id"] for event in adapter.observed_events(rows)}
            self.assertEqual(len(after_append - existing_ids), 1)
            self.assertTrue(existing_ids <= after_append)

    def test_missing_binding_source_does_not_invent_identity_from_proxy_or_ip(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory).resolve()
            source, output = parent / "capture", parent / "prepared"
            sha = fixture(source, bindings=False)
            adapter.prepare(source, sha, output, trusted_proxy=adapter.PROXY)
            windows = [json.loads(line) for line in (output / "windows.jsonl").read_text().splitlines()]
            self.assertTrue(all(window["correlation"]["ambiguous"] for window in windows))
            self.assertTrue(all(not window["correlation"]["identity_verified"] for window in windows))


if __name__ == "__main__":unittest.main()
