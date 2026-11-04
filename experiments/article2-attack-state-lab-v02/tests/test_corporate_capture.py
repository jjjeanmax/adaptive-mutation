"""Capture validation uses fixtures only; no SSH or current target log reads."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[1] / "deployment" / "corporate-services" / "capture_observations.py"
SPEC = importlib.util.spec_from_file_location("corporate_capture", SOURCE)
capture = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(capture)


def record(name):
    request_id, session = str(uuid.uuid4()), str(uuid.uuid4())
    if name == "api-access.jsonl":
        return dict(time=100.0, remote_addr="10.10.10.10", sensor_id="internal-api", host="api-backend.lab.test",
                    request_id=request_id, uri="/api/items/1", request_method="GET", status=200,
                    body_bytes_sent=25, request_time=.01, http_x_forwarded_for="10.10.20.10")
    if name == "iam-observations.jsonl":
        return dict(timestamp=100.0, sensor_id="internal-api", request_id=request_id, session_id=session,
                    principal_id="alice", operation="auth_attempt", result="success")
    return dict(verified=True, authority="application", namespace="lab.test", valid_from_epoch=100.0,
                valid_until_epoch=100.01, selector=dict(sensor_id="internal-api", request_id=request_id),
                entity_kind="server_session", issuer_sensor_id="internal-api", server_session_id=session)


def encode(row):
    return (json.dumps(row, separators=(",", ":")) + "\n").encode()


def sample(send, target, receive):
    return dict(send_wall_ns=send, receive_wall_ns=receive, send_monotonic_ns=send + 500,
                receive_monotonic_ns=receive + 500, target_wall_ns=target, target_monotonic_ns=target + 100)


def file_entry(name):
    raw = encode(record(name))
    _, meta = capture.complete_prefix(name, raw)
    return dict(meta, category=capture.FILES[name], availability="present",
                source_path=f"{capture.LOG_DIRECTORY}/{name}",
                prefix_base64=base64.b64encode(raw).decode(),
                read_started={"wall_ns": 101_000_000_000, "monotonic_ns": 1_000_000_000},
                read_finished={"wall_ns": 101_100_000_000, "monotonic_ns": 1_100_000_000},
                source_stat={"device": 1, "inode": 100, "uid": 997, "mode": "0600",
                             "size_at_open": len(raw), "size_after_read": len(raw),
                             "mtime_ns_at_open": 100_000_000_000})


class CorporateCaptureTests(unittest.TestCase):
    def test_complete_prefix_preserves_bytes_and_discards_only_final_fragment(self):
        raw = encode(record("api-access.jsonl"))
        prefix, meta = capture.complete_prefix("api-access.jsonl", raw + b'{"password":"\xf0\x9f')
        self.assertEqual(prefix, raw)
        self.assertEqual(meta["dropped_incomplete_tail_bytes"], 15)
        self.assertEqual(meta["records"], 1)
        self.assertEqual(meta["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertNotIn("password", json.dumps(meta))
        with self.assertRaises(ValueError):
            capture.complete_prefix("api-access.jsonl", raw + b'{"password":"\xf0\x9f\n')

    def test_complete_credentials_gt_unknown_nested_fields_and_nonfinite_fail_closed(self):
        for field in ("password", "cookie", "scenario", "q_true", "received_s", "ground_truth"):
            row = record("api-access.jsonl")
            row[field] = "must-not-export"
            with self.subTest(field=field), self.assertRaises(ValueError):
                capture.complete_prefix("api-access.jsonl", encode(row))
        binding = record("api-bindings.jsonl")
        binding["selector"]["scenario"] = "hidden"
        with self.assertRaises(ValueError):
            capture.complete_prefix("api-bindings.jsonl", encode(binding))
        for raw in (b'{"time":1,"time":2}\n', b'{"time":NaN}\n', b'\xff\n', b'\n'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                capture.complete_prefix("api-access.jsonl", raw)

    def test_oversized_or_arbitrary_path_is_not_silently_truncated_or_collected(self):
        with self.assertRaises(ValueError):
            capture.complete_prefix("api-access.jsonl", b" " * (capture.MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            capture.complete_prefix("operator-secrets.jsonl", b"{}\n")
        row = record("api-access.jsonl")
        row["uri"] = "/api/login?password=private"
        with self.assertRaises(ValueError):
            capture.complete_prefix("api-access.jsonl", encode(row))

    def test_target_schema_accepts_anonymous_authenticated_and_attempted_iam_objects(self):
        for name in capture.FILES:
            capture.complete_prefix(name, encode(record(name)))
        binding = record("api-bindings.jsonl")
        for key in ("entity_kind", "issuer_sensor_id", "server_session_id"):
            binding.pop(key)
        binding.update(principal_id="alice", source_context={"identity_verified": True})
        self.assertEqual(capture.complete_prefix("api-bindings.jsonl", encode(binding))[1]["records"], 1)
        binding["source_context"]["managed_device"] = True
        with self.assertRaises(ValueError):
            capture.complete_prefix("api-bindings.jsonl", encode(binding))
        denied = record("api-access.jsonl")
        denied.update(remote_addr="10.10.20.10", status=403)
        with self.assertRaises(ValueError):
            capture.complete_prefix("api-access.jsonl", encode(denied))
        denied.pop("http_x_forwarded_for")
        capture.complete_prefix("api-access.jsonl", encode(denied))

    def test_measured_batch_lag_uses_clock_offset_and_never_assumed_point05(self):
        clock = capture.clock_estimate([sample(100_000_000_000, 102_000_000_000, 100_200_000_000),
                                        sample(100_000_000_000, 102_000_000_000, 100_400_000_000)])
        self.assertAlmostEqual(clock["target_minus_operator_s"], 1.9)
        self.assertAlmostEqual(clock["transport_midpoint_uncertainty_s"], .1)
        lag = capture.lag_summary(dict(first_event_epoch=100, last_event_epoch=102), 101_000_000_000, clock)
        self.assertAlmostEqual(lag["newest_event_s"], .9)
        self.assertAlmostEqual(lag["newest_interval_s"][0], .8)
        self.assertEqual(lag["stream_delivery_or_detection_latency"], "not_measured")
        negative = capture.lag_summary(dict(first_event_epoch=105, last_event_epoch=105), 101_000_000_000, clock)
        self.assertLess(negative["newest_event_s"], 0)
        stepped = sample(1_000_000_000, 2_000_000_000, 1_200_000_000)
        stepped["receive_wall_ns"] += 1_000_000_000
        with self.assertRaises(ValueError):
            capture.clock_estimate([stepped])

    def test_snapshot_manifest_keeps_enrichment_separate_and_checks_digest_before_write(self):
        files = {name: file_entry(name) for name in capture.FILES}
        identity = dict(unit=capture.UNIT, pid=1234, process_start_ticks=10000, uid=997,
                        boot_id=str(uuid.uuid4()), hostname="INTERNAL", management_ip=capture.TARGET,
                        management_mac=capture.MAC, management_interface="ens3", source_sha256=capture.API_SHA256)
        reply = dict(schema_version=1, files=files, producer=identity,
                     target_clock="NTPSynchronized=no", target_finished={"wall_ns": 101_000_000_000})
        clock = capture.clock_estimate([sample(100_000_000_000, 100_100_000_000, 100_200_000_000)])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            digest = capture.write_snapshot(root / "capture", reply, {"receive_wall_ns": 102_000_000_000}, clock, {})
            manifest_raw = (root / "capture" / "manifest.json").read_bytes()
            self.assertEqual(digest, hashlib.sha256(manifest_raw).hexdigest())
            self.assertFalse((root / "capture" / "observations" / "api-bindings.jsonl").exists())
            self.assertTrue((root / "capture" / "enrichment" / "api-bindings.jsonl").exists())
            self.assertEqual(set(p.name for p in (root / "capture" / "observations").iterdir()),
                             {"api-access.jsonl", "iam-observations.jsonl"})
            files["api-access.jsonl"]["sha256"] = "0" * 64
            with self.assertRaises(ValueError):
                capture.write_snapshot(root / "rejected", reply, {"receive_wall_ns": 102_000_000_000}, clock, {})
            self.assertFalse((root / "rejected").exists())

    def test_unexpected_credential_metadata_never_reaches_manifest_or_creates_output(self):
        identity = dict(unit=capture.UNIT, pid=1234, process_start_ticks=10000, uid=997,
                        boot_id=str(uuid.uuid4()), hostname="INTERNAL", management_ip=capture.TARGET,
                        management_mac=capture.MAC, management_interface="mgmt", source_sha256=capture.API_SHA256)
        reply = dict(schema_version=1, files={name: file_entry(name) for name in capture.FILES},
                     producer=identity, target_clock="NTPSynchronized=no",
                     target_finished={"wall_ns": 101_000_000_000})
        clock = capture.clock_estimate([sample(100_000_000_000, 100_100_000_000, 100_200_000_000)])
        with tempfile.TemporaryDirectory() as directory:
            for nested in (None, "read_started", "read_finished", "source_stat"):
                altered = copy.deepcopy(reply)
                entry = altered["files"]["api-access.jsonl"]
                destination = entry if nested is None else entry[nested]
                destination["password"] = "MUST_NOT_EXPORT"
                output = Path(directory).resolve() / (nested or "entry")
                with self.subTest(nested=nested), self.assertRaises(ValueError):
                    capture.write_snapshot(output, altered, {"receive_wall_ns": 102_000_000_000}, clock, {})
                self.assertFalse(output.exists())

    def test_collector_cannot_reenroll_a_different_target_or_producer(self):
        identity = dict(unit=capture.UNIT, pid=1234, process_start_ticks=10000, uid=997,
                        boot_id=str(uuid.uuid4()), hostname="INTERNAL", management_ip=capture.TARGET,
                        management_mac=capture.MAC, management_interface="ens3", source_sha256=capture.API_SHA256)
        capture.validate_producer(identity)
        for key, value in (("hostname", "DMZ"), ("management_mac", "00:00:00:00:00:00"),
                           ("source_sha256", "0" * 64), ("unit", "ssh.service"), ("pid", 0)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                capture.validate_producer({**identity, key: value})


class OperatorClockTests(unittest.TestCase):
    def test_ssh_timing_uses_precise_wall_and_qpc_without_coarse_tick_clock(self):
        channel = SimpleNamespace(shutdown_write=lambda: None, recv_exit_status=lambda: 0)
        client = SimpleNamespace(exec_command=lambda *a, **k: (
            SimpleNamespace(channel=channel),
            SimpleNamespace(channel=channel, read=lambda limit: b'{}'), None))
        with patch.object(capture, 'operator_wall_ns', side_effect=[1_000_000_000, 1_017_000_000]), \
             patch.object(capture.time, 'perf_counter_ns', side_effect=[2_000_000_000, 2_017_000_000]), \
             patch.object(capture.time, 'monotonic_ns', side_effect=AssertionError('coarse tick clock must not be read')):
            raw, measured = capture.ssh_read(client, 'fixed-read')
        self.assertEqual(raw, b'{}')
        self.assertEqual(measured['receive_wall_ns'] - measured['send_wall_ns'], 17_000_000)
        self.assertEqual(measured['receive_monotonic_ns'] - measured['send_monotonic_ns'], 17_000_000)


if __name__ == "__main__":
    unittest.main()
