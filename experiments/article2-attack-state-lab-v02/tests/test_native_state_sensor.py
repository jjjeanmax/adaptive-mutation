"""Offline contract/provenance regressions. No sockets, PKI, hosts or models."""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1] / "deployment/native-state-sensor"
sys.path.insert(0, str(SOURCE))
import contract as native_contract
import service as native_service
import evidence as native_evidence
import collector as native_collector
import plan_deployment as native_plan
import prepare_credentials as native_credentials

T = 1700000000.0
BOOT = "a" * 32
SESSION = "b" * 64
PIN = "c" * 64
SHA = "d" * 64
UID = 62020
PYTHON = "/usr/bin/python3.12"


def enrollment(asset="DMZ"):
    return {"asset_id": asset, "uid": UID, "python_executable": PYTHON, "clock_ticks": 100,
            "fixture_sha256": SHA,
            "allowed_peers": [{"ip": "10.10.20.10" if asset == "DMZ" else "10.10.10.10",
                               "certificate_sha256": PIN}]}


def calibration(asset="DMZ", offset=1.5):
    return {"schema_version": 1, "asset_id": asset, "boot_id": BOOT,
            "method": "reference-bracketed-native-clock",
            "samples": [{"reference_before_epoch": epoch + offset - .01, "native_epoch": epoch,
                         "reference_after_epoch": epoch + offset + .01} for epoch in (T - 1, T + 5)],
            "valid_raw_start_epoch": T - .5, "valid_raw_end_epoch": T + 4}


def record(operation, delta, *, asset="DMZ", **extra):
    server = [native_contract.ASSETS[asset], 9443]
    peer = ["10.10.20.10" if asset == "DMZ" else "10.10.10.10", 50000]
    event = {"schema_version": 1, "producer": native_contract.PRODUCER,
             "boot_id": BOOT, "pid": 123, "start_ticks": 100000, "process_ref": "123:100000",
             "session_id": SESSION, "operation": operation, "result": "success",
             "occurred_epoch": T + delta, "monotonic_ns": int((1000 + delta) * 1e9),
             "socket": {"client": peer, "server": server}, **extra}
    return {"__CURSOR": f"cursor-{operation}-{delta}", "__REALTIME_TIMESTAMP": str(int((T + delta + .001) * 1e6)),
            "_BOOT_ID": BOOT, "_PID": "123", "_UID": str(UID), "_SYSTEMD_UNIT": native_contract.UNIT,
            "SYSLOG_IDENTIFIER": "lab02-native-state", "MESSAGE": json.dumps(event)}


def authentication(*, asset="DMZ"):
    return record("authentication", .01, asset=asset, peer_certificate_sha256=PIN, tls_version="TLSv1.3")


def syscall(serial, number, delta, *, pid=123, exit=0, extra="", records=()):
    base = f"msg=audit({T + delta:.3f}:{serial}): "
    lines = [f'type=SYSCALL {base}arch=c000003e syscall={number} success=yes exit={exit} pid={pid} ppid=100 uid={UID} exe="{PYTHON}" key="lab02_native_uid" {extra}']
    return lines + [f"type={kind} {base}{body}" for kind, body in records]


def exec_lines(serial=1):
    return syscall(serial, 59, 0, records=[("EXECVE", f'argc=5 a0="{PYTHON}" a1="/opt/lab02/native-state-sensor/service.py" a2="worker" a3="--fd" a4="7"')])


def capture_context(audits, asset="INTERNAL"):
    size = max(row["capture_byte_end"] for row in audits)
    return {"schema_version": 1, "collector": "root-native-journal-audit-v1", "asset_id": asset, "boot_id": BOOT,
            "native_start_epoch": T - .1, "native_end_epoch": T + 1,
            "audit_start_offset": 500, "audit_end_offset": 500 + size,
            "artifacts": [{"path": "audit.log", "bytes": size, "sha256": "e" * 64}]}


def q3_rows():
    return [authentication(), record("execution_context", .02),
            record("discovery_action", .03, discovery="uname", inventory={"system": "Linux"},
                   started_epoch=T + .024, completed_epoch=T + .026,
                   started_monotonic_ns=1000024000000, completed_monotonic_ns=1000026000000)]


def q3_audits():
    return native_evidence.parse_audit(exec_lines() + syscall(2, 63, .025))


def change_message(row, **values):
    event = json.loads(row["MESSAGE"])
    event.update(values)
    row["MESSAGE"] = json.dumps(event)


def fixture_capture():
    proof = {"path": str(native_contract.FIXTURE), "device": 2049, "inode": 99,
             "fd": 8, "bytes_read": 42, "sha256": SHA}
    rows = [authentication(), record("execution_context", .02),
            record("fixture_read", .04, fixture=proof, started_epoch=T + .035, completed_epoch=T + .037,
                   started_monotonic_ns=1000035000000, completed_monotonic_ns=1000037000000),
            record("response_queued", .041, application_bytes_queued=100, transport_delivery_proven=False)]
    lines = exec_lines() + syscall(5, 257, .035, exit=8,
                records=[("PATH", 'name="/srv/lab02-native/fixture.bin" inode=99 dev=08:01')])
    lines += syscall(6, 0, .036, exit=42, extra="a0=8")
    return rows, lines


class WireContractTests(unittest.TestCase):
    def test_reject_arbitrary_command_path_target_and_flags(self):
        for request in ({"operation": "inventory", "argv": ["sh"]},
                        {"operation": "read_fixture", "path": "/etc/shadow"},
                        {"operation": "remote_inventory", "target": "127.0.0.1"},
                        {"operation": "shell"}, {"operation": ["inventory"]}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                native_contract.request_operation(request, asset="DMZ", opened=True)

    def test_auth_session_order_and_direction(self):
        with self.assertRaises(ValueError):
            native_contract.request_operation({"operation": "inventory"}, asset="DMZ", opened=False)
        with self.assertRaises(ValueError):
            native_contract.request_operation({"operation": "open_session"}, asset="DMZ", opened=True)
        with self.assertRaises(ValueError):
            native_contract.request_operation({"operation": "remote_inventory"}, asset="INTERNAL", opened=True)
        self.assertEqual(native_contract.request_operation({"operation": "open_session"}, asset="DMZ", opened=False), "open_session")

    def test_bounded_frames_and_no_success_from_eof(self):
        class Fake:
            def __init__(self, data): self.data = bytearray(data)
            def recv(self, size):
                value = self.data[:size]; del self.data[:size]; return bytes(value)
        with self.assertRaises(ValueError):
            native_service.read_message(Fake(b"x" * 257 + b"\n"), 256)
        with self.assertRaises(EOFError):
            native_service.read_message(Fake(b""), 256)
        with self.assertRaises(ValueError):
            native_service.read_message(Fake(b"[]\n"), 256)

    def test_peer_pin_and_ip_both_required(self):
        cert = b"test certificate bytes, not PKI"
        config = {"allowed_peers": [{"ip": "10.10.10.10", "certificate_sha256": hashlib.sha256(cert).hexdigest()}]}
        self.assertTrue(native_service.peer_authorized(config, "10.10.10.10", cert))
        self.assertFalse(native_service.peer_authorized(config, "10.10.40.4", cert))
        self.assertFalse(native_service.peer_authorized(config, "10.10.10.10", b"other"))

    def test_enqueue_does_not_claim_delivery(self):
        class Fake:
            def sendall(self, value): self.value = value
        target = Fake()
        self.assertGreater(native_service.write_message(target, {"result": "success"}), 0)
        self.assertEqual(json.loads(target.value), {"result": "success"})
        self.assertNotIn(b"delivered", target.value)

    def test_native_journal_datagram_terminates_every_field_including_message(self):
        class Fake:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def settimeout(self, value): pass
            def connect(self, path): self.path = path
            def sendall(self, data): self.data = data
        fake = Fake()
        with patch.object(native_service.socket, "socket", return_value=fake), \
             patch.object(native_service.socket, "AF_UNIX", 1, create=True):
            native_service.emit({"operation": "discovery_action", "value": "line1\nline2"})
        self.assertTrue(fake.data.endswith(b"\n"))
        fields = dict(line.split(b"=", 1) for line in fake.data.splitlines())
        self.assertEqual(json.loads(fields[b"MESSAGE"])["value"], "line1\nline2")
        self.assertEqual(fake.path, "/run/systemd/journal/socket")

    def test_native_connect_is_kernel_blocking_with_timeout_before_tls_io_mode(self):
        calls = []
        class Fake:
            def setblocking(self, flag): calls.append(("blocking", flag))
            def setsockopt(self, level, option, value): calls.append(("send_timeout", native_service.struct.unpack("@ll", value)))
            def bind(self, value): calls.append(("bind", value))
            def connect(self, value): calls.append(("connect", value))
            def settimeout(self, value): calls.append(("io_timeout", value))
        native_service.bounded_native_connect(Fake())
        self.assertEqual(calls, [("blocking", True), ("send_timeout", (3, 0)),
                                 ("bind", ("10.10.10.10", 0)), ("connect", ("10.10.30.10", 9443)),
                                 ("io_timeout", 3.0)])

    def test_native_connect_einprogress_is_not_completed_or_recorded_as_success(self):
        class Fake:
            def setblocking(self, flag): pass
            def setsockopt(self, *args): pass
            def bind(self, *args): pass
            def connect(self, *args): raise BlockingIOError(115, "in progress")
            def settimeout(self, *args): raise AssertionError("TLS/I/O phase cannot start after incomplete connect")
        with patch.object(native_service, "emit") as emit, self.assertRaises(BlockingIOError):
            native_service.bounded_native_connect(Fake())
        emit.assert_not_called()


class NativeProofTests(unittest.TestCase):
    def project(self, rows=None, audits=None, asset="DMZ", clock=None):
        audited = audits if audits is not None else q3_audits()
        return native_evidence.project(rows if rows is not None else q3_rows(), audited,
                                       enrollment(asset), calibration(asset) if clock is None else clock,
                                       capture_context=capture_context(audited, asset))

    def test_q3_requires_independent_exec_and_actual_discovery(self):
        facts, proofs = self.project()
        self.assertEqual([row["operation"] for row in facts], ["execution_context", "discovery_action"])
        self.assertEqual(facts[1]["process_ref"], facts[0]["process_ref"])
        self.assertAlmostEqual(facts[1]["occurred_epoch"], T + .03 + 1.5)
        self.assertEqual(proofs[2]["raw_occurred_epoch"], T + .03)
        self.assertEqual(len(proofs[2]["audit_ids"]), 2)
        self.assertIn("clock_uncertainty_s", proofs[2])
        self.assertNotIn("scenario", json.dumps(facts))
        self.assertNotIn("state", facts[0])

    def test_enriched_audit_keeps_raw_and_uses_kernel_fields(self):
        lines = [line + '\x1dARCH=x86_64 SYSCALL=wrong UID="wrong"' for line in exec_lines() + syscall(2, 63, .025)]
        audits = native_evidence.parse_audit(lines)
        facts, _ = self.project(audits=audits)
        self.assertEqual(len(facts), 2)
        self.assertIn("\x1dARCH=", audits[0]["records"][0]["raw"])
        self.assertEqual(audits[0]["uid"], UID)

    def test_reject_missing_exec_discovery_and_wrong_executable(self):
        for audits in ([], q3_audits()[:1],
                       native_evidence.parse_audit([line.replace("service.py", "corporate_api.py") for line in exec_lines()] + syscall(2, 63, .025))):
            with self.subTest(audits=len(audits)), self.assertRaises(ValueError):
                self.project(audits=audits)

    def test_reject_api_proxy_or_claimed_pid_uid_and_boot(self):
        edits = ({"_SYSTEMD_UNIT": "lab02-api.service"}, {"_PID": "999"},
                 {"_UID": "0"}, {"_BOOT_ID": "f" * 32}, {"SYSLOG_IDENTIFIER": "apache2"})
        for edit in edits:
            rows = q3_rows(); rows[1].update(edit)
            with self.subTest(edit=edit), self.assertRaises(ValueError): self.project(rows)

    def test_reject_pid_reuse_startticks_and_replayed_cursor(self):
        rows = q3_rows(); change_message(rows[1], start_ticks=1, process_ref="123:1")
        with self.assertRaisesRegex(ValueError, "EXECVE"): self.project(rows)
        rows = q3_rows(); rows.append(copy.deepcopy(rows[1]))
        with self.assertRaisesRegex(ValueError, "cursor"): self.project(rows)

    def test_refuse_unauthed_session_or_wrong_certificate(self):
        with self.assertRaisesRegex(ValueError, "authenticated"): self.project(q3_rows()[1:])
        rows = q3_rows(); change_message(rows[0], peer_certificate_sha256="f" * 64)
        with self.assertRaisesRegex(ValueError, "pin"): self.project(rows)

    def test_no_controller_state_or_scenario_labels_in_native_observations(self):
        for field in ("state", "q3", "scenario_id", "attacker_role", "controller_event_id"):
            rows = q3_rows(); change_message(rows[-1], **{field: "pretend-proof"})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "unknown native fields"):
                self.project(rows)

    def test_remote_source_needs_actual_kernel_connect_exact_target(self):
        remote_socket = {"client": ["10.10.10.10", 51000], "server": ["10.10.30.10", 9443]}
        cid = native_contract.connection_id(tuple(remote_socket["client"]), tuple(remote_socket["server"]))
        rows = [authentication(), record("execution_context", .02),
                record("remote_connection", .03, remote_socket=remote_socket, connection_id=cid,
                       connect_started_epoch=T + .028, connect_completed_epoch=T + .03,
                       auth_session_id="e" * 64, target_asset_id="INTERNAL")]
        lines = exec_lines() + syscall(3, 42, .029, records=[("SOCKADDR", "saddr=020024e30a0a1e0a0000000000000000")])
        facts, _ = self.project(rows, native_evidence.parse_audit(lines))
        self.assertEqual(facts[-1]["operation"], "remote_connection")
        self.assertEqual(facts[-1]["target_asset_id"], "INTERNAL")
        with self.assertRaisesRegex(ValueError, "kernel connect"): self.project(rows, native_evidence.parse_audit(exec_lines()))
        change_message(rows[-1], remote_socket={"client": ["10.10.10.10", 51000], "server": ["10.10.30.10", 8443]})
        with self.assertRaises(ValueError): self.project(rows, native_evidence.parse_audit(lines))

    def test_remote_receiver_requires_real_parent_accept_and_same_worker(self):
        rows = [authentication(asset="INTERNAL"), record("execution_context", .02, asset="INTERNAL")]
        cid = native_contract.connection_id(("10.10.10.10", 50000), ("10.10.30.10", 9443))
        rows.append(record("session_open", .03, asset="INTERNAL", connection_id=cid, auth_session_id=SESSION))
        accepted = syscall(4, 288, -.003, pid=100, exit=7,
                           records=[("SOCKADDR", "saddr=0200c3500a0a0a0a0000000000000000")])
        facts, _ = self.project(rows, native_evidence.parse_audit(accepted + exec_lines(serial=10)), asset="INTERNAL")
        self.assertEqual([item["operation"] for item in facts], ["remote_authentication", "execution_context", "remote_session_open"])
        self.assertEqual(facts[0]["process_ref"], facts[-1]["process_ref"])
        with self.assertRaisesRegex(ValueError, "accepted socket"):
            self.project(rows, native_evidence.parse_audit(exec_lines()), asset="INTERNAL")
        rows[0]["_SYSTEMD_UNIT"] = "lab02-api.service"
        with self.assertRaises(ValueError): self.project(rows, native_evidence.parse_audit(accepted + exec_lines(serial=10)), asset="INTERNAL")

    def test_coarse_entry_bucket_is_past_only_bounded_and_ambiguity_refuses(self):
        facts, proofs = self.project(audits=native_evidence.parse_audit(exec_lines() + syscall(2, 63, .015)))
        self.assertEqual(facts[-1]["operation"], "discovery_action")
        self.assertEqual(proofs[-1]["audit_entry_epochs"][-1], T + .015)
        self.assertEqual(proofs[-1]["audit_entry_uncertainty_s"], .011)
        self.assertEqual(facts[-1]["occurred_epoch"], T + .03 + 1.5)
        for lines in (exec_lines() + syscall(2, 63, .012),
                      exec_lines() + syscall(2, 63, .027),
                      exec_lines() + syscall(2, 63, .015) + syscall(3, 63, .025)):
            with self.assertRaisesRegex(ValueError, "uname syscall"):
                self.project(audits=native_evidence.parse_audit(lines))

    def test_old_entry_accept_requires_current_slice_fd_parent_exe_peer_and_order(self):
        rows = [authentication(asset="INTERNAL"), record("execution_context", .02, asset="INTERNAL")]
        cid = native_contract.connection_id(("10.10.10.10", 50000), ("10.10.30.10", 9443))
        rows.append(record("session_open", .03, asset="INTERNAL", connection_id=cid, auth_session_id=SESSION))
        accepted = syscall(4, 288, -65, pid=100, exit=7,
                           records=[("SOCKADDR", "saddr=0200c3500a0a0a0a0000000000000000")])
        lines = accepted + exec_lines(serial=10)
        audited = native_evidence.parse_audit(lines)
        facts, proofs = self.project(rows, audited, asset="INTERNAL")
        self.assertEqual(facts[-1]["operation"], "remote_session_open")
        receipt = proofs[-1]["accepted_socket_proof"]
        self.assertEqual(receipt["raw_entry_epoch"], T - 65)
        self.assertEqual(receipt["returned_fd"], 7)
        self.assertLess(receipt["audit_serial"], receipt["before_child_exec_serial"])
        self.assertLessEqual(receipt["capture_absolute_byte_end"], receipt["before_child_exec_capture_byte_start"])
        variants = ([line.replace("pid=100 ", "pid=101 ") for line in accepted] + exec_lines(serial=10),
                    [line.replace("uid=62020", "uid=62021") for line in accepted] + exec_lines(serial=10),
                    [line.replace('exe="/usr/bin/python3.12"', 'exe="/usr/bin/other"') for line in accepted] + exec_lines(serial=10),
                    [line.replace("exit=7", "exit=8") for line in accepted] + exec_lines(serial=10),
                    [line.replace("success=yes", "success=no") for line in accepted] + exec_lines(serial=10),
                    [line.replace("c3500a0a0a0a", "c3510a0a0a0a") for line in accepted] + exec_lines(serial=10),
                    accepted + exec_lines(serial=3),
                    exec_lines(serial=10) + accepted,
                    accepted + syscall(5, 288, -64, pid=100, exit=7, records=[("SOCKADDR", "saddr=0200c3500a0a0a0a0000000000000000")]) + exec_lines(serial=10))
        for modified in variants:
            with self.subTest(first=modified[0]), self.assertRaisesRegex(ValueError, "actual accepted socket"):
                self.project(rows, native_evidence.parse_audit(modified), asset="INTERNAL")
        with self.assertRaisesRegex(ValueError, "capture slice"):
            native_evidence.project(rows, audited, enrollment("INTERNAL"), calibration("INTERNAL"))
        context = capture_context(audited); context["audit_end_offset"] -= 1
        with self.assertRaisesRegex(ValueError, "capture slice"):
            native_evidence.project(rows, audited, enrollment("INTERNAL"), calibration("INTERNAL"), capture_context=context)

    def test_fixture_is_read_only_evidence_never_completion_or_q5_fact(self):
        fixture = {"path": str(native_contract.FIXTURE), "device": 2049, "inode": 99,
                   "fd": 8, "bytes_read": 42, "sha256": SHA}
        rows = [authentication(), record("execution_context", .02),
                record("fixture_read", .04, fixture=fixture, started_epoch=T + .035, completed_epoch=T + .037,
                       started_monotonic_ns=1000035000000, completed_monotonic_ns=1000037000000),
                record("response_queued", .041, application_bytes_queued=100, transport_delivery_proven=False)]
        lines = exec_lines() + syscall(5, 257, .035, exit=8,
                    records=[("PATH", 'name="/srv/lab02-native/fixture.bin" inode=99 dev=08:01')])
        lines += syscall(6, 0, .036, exit=42, extra="a0=8")
        facts, receipts = self.project(rows, native_evidence.parse_audit(lines))
        self.assertEqual([row["operation"] for row in facts], ["execution_context"])
        self.assertFalse(receipts[-1]["remote_delivery_proven"])
        self.assertFalse(receipts[-2]["native_gate_supported"])
        bad_queue = copy.deepcopy(rows); change_message(bad_queue[-1], transport_delivery_proven=True)
        with self.assertRaisesRegex(ValueError, "cannot claim remote delivery"):
            self.project(bad_queue, native_evidence.parse_audit(lines))
        with self.assertRaisesRegex(ValueError, "actual byte read"):
            self.project(rows, native_evidence.parse_audit(lines[:-1]))
        wrong_device = [line.replace("dev=08:01", "dev=08:02") for line in lines]
        with self.assertRaisesRegex(ValueError, "fixed file open"):
            self.project(rows, native_evidence.parse_audit(wrong_device))
        fixture["bytes_read"] = 4097; change_message(rows[2], fixture=fixture)
        with self.assertRaises(ValueError): self.project(rows, native_evidence.parse_audit(lines))

    def test_optin_audited_collection_is_local_read_only_and_legacy_is_unchanged(self):
        rows, lines = fixture_capture(); audits = native_evidence.parse_audit(lines)
        legacy, _ = native_evidence.project(rows, audits, enrollment(), calibration())
        collected, proofs = native_evidence.project(rows, audits, enrollment(), calibration(), include_collection=True)
        self.assertEqual([row["operation"] for row in legacy], ["execution_context"])
        self.assertEqual([row["operation"] for row in collected], ["execution_context", "collection_action"])
        self.assertEqual(collected[0]["process_ref"], collected[1]["process_ref"])
        self.assertEqual(collected[0]["session_id"], collected[1]["session_id"])
        self.assertEqual(proofs[2]["claim_kind"], "collection_only_no_remote_completion")
        self.assertEqual(len(proofs[2]["audit_ids"]), 3)
        self.assertFalse(proofs[2]["remote_delivery_proven"])
        self.assertFalse(proofs[3]["native_gate_supported"])

    def test_optin_collection_cannot_bypass_tampered_or_missing_file_read_audit(self):
        rows, lines = fixture_capture()
        variants = (lines[:-1], [line.replace("exit=42", "exit=41") for line in lines],
                    [line.replace("inode=99", "inode=100") for line in lines])
        for changed in variants:
            with self.subTest(last=changed[-1]), self.assertRaisesRegex(ValueError, "fixed file open|actual byte read"):
                native_evidence.project(rows, native_evidence.parse_audit(changed), enrollment(), calibration(), include_collection=True)


class ClockAndCaptureTests(unittest.TestCase):
    def test_signer_uses_utc_validity_with_existing_cryptography41_api(self):
        from datetime import datetime, timezone
        class Certificate:
            not_valid_before = datetime(2026, 1, 1)
            not_valid_after = datetime(2027, 1, 1)
        before, after = native_credentials.validity_utc(Certificate())
        self.assertEqual(before.tzinfo, timezone.utc)
        self.assertEqual(after.tzinfo, timezone.utc)
        self.assertEqual(before.year, 2026)

    def test_no_identity_offset_default_or_receipt_based_retiming(self):
        for clock in ({}, {**calibration(), "method": "align_to_receipt"},
                      {**calibration(), "valid_raw_end_epoch": T + 99}):
            with self.subTest(clock=clock.get("method")), self.assertRaises(ValueError):
                native_evidence.clock_calibration(clock, "DMZ", BOOT)
        clock = calibration(); clock["samples"][1]["native_epoch"] -= 2
        with self.assertRaisesRegex(ValueError, "clock step"):
            native_evidence.clock_calibration(clock, "DMZ", BOOT)

    def test_capture_requires_pinned_sibling_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = []
            for name, value in {"journal.jsonl": b"", "audit.log": b"", "enrollment.json": json.dumps(enrollment()).encode()}.items():
                (root / name).write_bytes(value)
                artifacts.append({"path": name, "sha256": hashlib.sha256(value).hexdigest(), "bytes": len(value)})
            manifest = {"schema_version": 1, "collector": "root-native-journal-audit-v1", "asset_id": "DMZ", "artifacts": artifacts}
            path = root / "raw-capture.json"; path.write_text(json.dumps(manifest))
            native_collector.load_capture(path)
            (root / "audit.log").write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "digest"): native_collector.load_capture(path)
            manifest["artifacts"][0]["path"] = "../journal.jsonl"; path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "sibling"): native_collector.load_capture(path)

    def test_offline_capture_to_core_native_snapshot(self):
        from enterprise_context import load_native_evidence
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); artifacts = []
            content = {"journal.jsonl": b"".join(json.dumps(row).encode() + b"\n" for row in q3_rows()),
                       "audit.log": ("\n".join(exec_lines() + syscall(2, 63, .025)) + "\n").encode(),
                       "enrollment.json": json.dumps(enrollment()).encode()}
            for name, value in content.items():
                (root / name).write_bytes(value)
                artifacts.append({"path": name, "sha256": hashlib.sha256(value).hexdigest(), "bytes": len(value)})
            manifest = {"schema_version": 1, "collector": "root-native-journal-audit-v1", "asset_id": "DMZ",
                        "boot_id": BOOT, "native_start_epoch": T - .1, "native_end_epoch": T + 1,
                        "artifacts": artifacts}
            path = root / "raw-capture.json"; path.write_text(json.dumps(manifest))
            clock = root / "clock.json"; clock.write_text(json.dumps(calibration()))
            converted = native_collector.convert(path, clock, root / "converted", T + 1.4)
            profile = json.loads((SOURCE.parents[1] / "config/enterprise_profile_r07.json").read_text())
            evidence = load_native_evidence(converted, profile)
            self.assertEqual(len(evidence.facts), 2)
            receipt = json.loads((converted.parent / "conversion.json").read_text())
            self.assertEqual(receipt["raw_clock_calibration"], calibration())

    def test_plan_is_review_only_and_audit_rule_is_owned_without_flush(self):
        plan = native_plan.plan("DMZ", UID)
        self.assertEqual(plan["status"], "REVIEW_ONLY_NO_LIVE_APPLY")
        self.assertEqual(plan["network_proposal"]["outbound"], [{"source": "10.10.10.10", "destination": "10.10.30.10", "tcp_destination_port": 9443}])
        rule = plan["audit"]["append_only_owned_rules"][0]
        self.assertIn(f"uid={UID}", rule)
        self.assertNotIn(" -D", rule)
        with self.assertRaises(ValueError): native_plan.plan("DMZ", 0)
        with patch.object(native_plan, "plan", wraps=native_plan.plan), patch("subprocess.run") as run:
            native_plan.plan("INTERNAL", UID)
            run.assert_not_called()

    def test_signer_refuses_current_windows_environment_before_reading_ca(self):
        with patch.object(native_credentials.os, "name", "nt"), patch.object(Path, "read_bytes") as read:
            with self.assertRaisesRegex(ValueError, "EVE operator"):
                native_credentials.operator_destination(Path("/root/lab02-native-private-test"))
            read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
