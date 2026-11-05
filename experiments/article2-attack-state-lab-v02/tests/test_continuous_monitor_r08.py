"""Temporary signed raw-stream fixtures, not live source/accuracy evidence."""
import base64
import copy
import io
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from types import SimpleNamespace

SOURCE = Path(__file__).resolve().parents[1] / "deployment" / "continuous-monitor-r08"
sys.path.insert(0, str(SOURCE))
import cmr08_contract as c
import cmr08_producer as p
import cmr08_collector as collector
import cmr08_admission as admission


class ChunkTransport(collector.DeadlineTransport):
    def __init__(self, chunks):self.chunks = list(chunks)
    def read_chunk(self, maximum, timeout_s):
        if not self.chunks:return b""
        item = self.chunks.pop(0)
        if isinstance(item, BaseException):raise item
        if len(item) > maximum:self.chunks.insert(0, item[maximum:]);item = item[:maximum]
        return item


class ContinuousMonitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl = shutil.which("openssl") or str(Path(r"C:\Program Files\Git\usr\bin\openssl.exe"))
        if not Path(cls.openssl).is_file():raise unittest.SkipTest("OpenSSL Ed25519 fixture dependency unavailable")
        cls.directory = tempfile.TemporaryDirectory(prefix="cmr08-fixture-keys-")
        cls.private = Path(cls.directory.name) / "source.key";cls.public = cls.private.with_suffix(".pub")
        for args in (["genpkey", "-algorithm", "ED25519", "-out", str(cls.private)],
                     ["pkey", "-in", str(cls.private), "-pubout", "-out", str(cls.public)]):
            subprocess.run([cls.openssl, *args], check=True, capture_output=True, timeout=10)
        cls.public_pin = c.sha(cls.public.read_bytes())
        cls.key = c.OpenSSLSourceKey(cls.openssl, cls.public, cls.public_pin, private_key=cls.private)

    @classmethod
    def tearDownClass(cls):cls.directory.cleanup()

    def setUp(self):
        self.enrollment = {"schema_version": 2, "kind": c.ENROLLMENT_KIND, "source_id": "fixture-DMZ", "asset_id": "DMZ",
            "public_key_sha256": self.public_pin, "monitor_code_sha256": {name: "a"*64 for name in c.SOURCE_MODULES},
            "journal_units": ["lab02-data-agent-v2.service"], "audit_rules_sha256": "b"*64, "audit_config_sha256": "c"*64,
            "monitor_protocol_sha256": c.AMENDMENT_SHA256,
            "audit_custody": {"kind": "ubuntu_audit_dirfd_writer_v1",
                "var_log": {"path": "/var/log", "uid": 0, "gid": 102, "mode": 0o775, "group_name": "syslog"},
                "trusted_syslog_members": [{"name": "syslog", "uid": 101, "primary_gid": 102}],
                "attacked_uids": [62020], "identity_files_sha256": {name: "f"*64 for name in ("/etc/group", "/etc/passwd", "/etc/nsswitch.conf")}}}
        self.enrollment_raw = c.canonical(self.enrollment) + b"\n"
        self.identity = {"boot_id": "1"*32, "machine_id_sha256": "d"*64, "pid": 1000, "startticks": 10,
            "uid": 0, "unit": c.UNIT, "invocation_id": "2"*32, "code_sha256": self.enrollment["monitor_code_sha256"]}
        self.builder = p.FrameBuilder(self.enrollment_raw, self.identity, self.key)
        self.audit_raw = b"type=SYSCALL msg=audit(1.000:1): success=yes\n"

    def parts(self, index=0, *, lost=0):
        fields = [b"_BOOT_ID="+b"1"*32, b"_SYSTEMD_UNIT=lab02-data-agent-v2.service", b"_UID=62020", b"MESSAGE=actual fixture raw bytes"]
        journal = {"cursor_before": "cursor-"+str(index), "cursor_after": "cursor-"+str(index+1),
            "records": [{"cursor": "cursor-"+str(index+1), "boot_id": "1"*32,
                "realtime_us": 1_000_000+index*1_000_000, "monotonic_us": 1_000_000+index*1_000_000,
                "fields_base64": [base64.b64encode(field).decode() for field in fields]}], "caught_up": True, "faults": []}
        offset = 100 + index*len(self.audit_raw)
        before = {"device": 1, "inode": 100, "offset": offset}
        after = {**before, "offset": offset+len(self.audit_raw)}
        audit = {"position_before": before, "position_after": after, "spans": [{**before,
            "end_offset": after["offset"], "raw_base64": base64.b64encode(self.audit_raw).decode()}],
            "at_observed_eof": True, "rotation_observed": False, "faults": []}
        health = {"status": {"enabled": "1", "pid": "100", "lost": str(lost), "backlog": "0"},
            "daemon": {"pid": 100, "startticks": 20, "exe": "/sbin/auditd"}, "rules_sha256": "b"*64,
            "config_sha256": "c"*64, "faults": []}
        instant = 1_000_000_000+index*1_000_000_000
        capture = {"start_monotonic_ns": instant, "end_monotonic_ns": instant+1_000_000,
            "start_epoch_ns": instant+10_000_000_000, "end_epoch_ns": instant+10_001_000_000}
        return journal, audit, health, copy.deepcopy(health), capture

    def frame(self, index=0, **kwargs):return self.builder.emit(*self.parts(index, **kwargs))

    def chain(self):return c.StreamVerifier(self.key, self.enrollment_raw)

    def capture(self, directory, stream):
        result = collector.collect_stream(stream, Path(directory)/"capture", enrollment_raw=self.enrollment_raw,
            enrollment_sha256=c.sha(self.enrollment_raw), verifier=self.key)
        value = admission.admit_capture(Path(result["manifest"]).parent, result["manifest_sha256"],
            enrollment_sha256=c.sha(self.enrollment_raw), public_key_sha256=self.public_pin,
            collector_source_sha256=c.sha(Path(collector.__file__).read_bytes()), openssl=self.openssl)
        return result, value

    def test_real_signatures_and_exact_bytes_roundtrip_remain_raw_only(self):
        wires = [self.frame(0), self.frame(1)]
        with tempfile.TemporaryDirectory() as directory:
            result, value = self.capture(directory, io.BytesIO(b"".join(wires)))
            self.assertEqual(result["accepted_prefix_frames"], 2)
            self.assertEqual([frame["frame_sha256"] for frame in value.evidence["frames"]], [c.sha(wire) for wire in wires])
            self.assertEqual(value.evidence["coverage"], "unobserved");self.assertFalse(value.evidence["healthy_idle_proved"])
            self.assertFalse(value.evidence["state_path_admitted"])
            with self.assertRaises(AttributeError):value.snapshot_sha256 = "forged"
            with self.assertRaisesRegex(ValueError, "independent pinned"):admission.AdmittedRawMonitorStream({})

    def test_self_hash_without_valid_signature_or_external_enrollment_fails(self):
        wire = self.frame();envelope = c.strict_json(wire)
        envelope["body"]["identity"]["uid"] = 62020
        envelope["body_sha256"] = c.sha(c.canonical(envelope["body"]))
        with self.assertRaisesRegex(ValueError, "signature rejected"):
            self.chain().accept(c.canonical(envelope)+b"\n")
        changed = copy.deepcopy(self.enrollment);changed["monitor_code_sha256"]["cmr08_producer.py"] = "e"*64
        with self.assertRaisesRegex(ValueError, "enrollment binding"):
            c.StreamVerifier(self.key, c.canonical(changed)+b"\n").accept(wire)
        with self.assertRaisesRegex(ValueError, "public-key pin"):
            c.OpenSSLSourceKey(self.openssl, self.public, "0"*64)

    def test_gap_duplicate_predecessor_reboot_and_restart_do_not_reconnect(self):
        first, second = self.frame(0), self.frame(1)
        chain = self.chain();chain.accept(first)
        with self.assertRaisesRegex(ValueError, "gap/duplicate/replay"):chain.accept(first)
        for field, value in (("seq", 3), ("previous_frame_sha256", "0"*64), ("stream_id", "other-stream")):
            chain = self.chain();chain.accept(first);body = c.strict_json(second)["body"];body[field] = value
            with self.assertRaises(ValueError):chain.accept(c.signed_frame(body, self.key))
        body = c.strict_json(second)["body"];body["identity"]["boot_id"] = "3"*32
        chain = self.chain();chain.accept(first)
        with self.assertRaises(ValueError):chain.accept(c.signed_frame(body, self.key))

    def test_retention_nearest_cursor_is_not_an_exact_anchor(self):
        reader = p.JournalReader.__new__(p.JournalReader)
        reader.cursor, reader.journal = "deleted-cursor", None
        reader.lib = mock.Mock()
        reader.lib.sd_journal_process.return_value = 0
        reader.lib.sd_journal_seek_cursor.return_value = 0
        reader.lib.sd_journal_next.return_value = 1
        reader.lib.sd_journal_test_cursor.return_value = 0  # Nearest surviving entry, not requested cursor.
        with self.assertRaisesRegex(p.SourceFault, "exact_cursor_not_retained"):reader.poll()

    def test_empty_initial_journal_later_entry_is_emitted_exactly_once(self):
        entries=[];position=[-1];lib=mock.Mock();libc=mock.Mock()
        def seek_tail(_):position[0]=len(entries);return 0
        def seek_head(_):position[0]=-1;return 0
        def previous(_):
            if not entries:return 0
            position[0]=len(entries)-1;return 1
        def next_entry(_):
            if position[0]+1>=len(entries):return 0
            position[0]+=1;return 1
        def seek_cursor(_,cursor):
            self.assertEqual(cursor,b'arrived-1');position[0]=-1;return 0
        lib.sd_journal_open.return_value=0;lib.sd_journal_add_match.return_value=0
        lib.sd_journal_set_data_threshold.return_value=0;lib.sd_journal_process.return_value=0
        lib.sd_journal_seek_tail.side_effect=seek_tail;lib.sd_journal_seek_head.side_effect=seek_head
        lib.sd_journal_previous.side_effect=previous;lib.sd_journal_next.side_effect=next_entry
        lib.sd_journal_seek_cursor.side_effect=seek_cursor;lib.sd_journal_test_cursor.return_value=1
        with mock.patch.object(p.ctypes.util,'find_library',return_value='fixture-systemd'),mock.patch.object(p.C,'CDLL',side_effect=[lib,libc]):
            reader=p.JournalReader(['lab02-data-agent-v2.service'],'1'*32)
        record=copy.deepcopy(self.parts()[0]['records'][0]);record['cursor']='arrived-1'
        reader._record=mock.Mock(return_value=record)
        try:
            empty=reader.poll();self.assertEqual(empty['records'],[])
            self.assertEqual(empty['faults'],['journal_initial_anchor_missing']);self.assertIsNone(reader.cursor)
            entries.append(record)
            arrived=reader.poll();self.assertEqual(arrived['records'],[record])
            self.assertEqual(arrived['cursor_before'],None);self.assertEqual(arrived['cursor_after'],'arrived-1')
            self.assertEqual(arrived['faults'],['journal_initial_anchor_missing'])
            again=reader.poll();self.assertEqual(again['records'],[]);self.assertEqual(again['faults'],[])
            self.assertEqual(reader._record.call_count,1);self.assertEqual(lib.sd_journal_seek_head.call_count,2)
            self.assertEqual(lib.sd_journal_test_cursor.call_count,1)
        finally:reader.close()

    def test_later_journal_read_failure_does_not_advance_emitted_checkpoint(self):
        first = self.frame(0)
        reader = p.JournalReader.__new__(p.JournalReader)
        reader.cursor, reader.journal, reader.lib = "cursor-1", None, mock.Mock()
        reader.lib.sd_journal_process.return_value = 0
        reader.lib.sd_journal_seek_cursor.return_value = 0
        reader.lib.sd_journal_next.side_effect = [1, 1, 1]
        reader.lib.sd_journal_test_cursor.return_value = 1
        parts = list(self.parts(1))
        reader._record = mock.Mock(side_effect=[parts[0]["records"][0], p.SourceFault("journal_record_size_cap")])
        with self.assertRaisesRegex(p.SourceFault, "record_size_cap"):reader.poll()
        self.assertEqual(reader.cursor, "cursor-1")
        parts[0] = {"cursor_before": reader.cursor, "cursor_after": reader.cursor,
            "records": [], "caught_up": False, "faults": ["journal_record_size_cap"]}
        terminal = self.builder.emit(*parts)
        chain = self.chain();chain.accept(first);_, diagnostics = chain.accept(terminal)
        self.assertIn("journal_record_size_cap", diagnostics)

    def test_hung_audit_status_is_an_explicit_source_fault_not_zero_counters(self):
        with mock.patch.object(p.subprocess, "run", side_effect=subprocess.TimeoutExpired("auditctl", 5)):
            with self.assertRaisesRegex(p.SourceFault, "query_timeout_or_error"):p.audit_health(self.enrollment)

    def test_actual_audit_file_offsets_rotation_and_late_old_inode_append(self):
        with tempfile.TemporaryDirectory() as directory:
            old, new = Path(directory)/"audit.old", Path(directory)/"audit.new"
            old.write_bytes(b"baseline\n");tail = p.AuditTail(old)
            try:
                with old.open("ab") as stream:stream.write(b"first\n")
                first = tail.poll();self.assertEqual(c.decode64(first["spans"][0]["raw_base64"], 100), b"first\n")
                new.write_bytes(b"second\n")
                # Repoint the fixture's directory entry without Windows rename
                # restrictions on an open fd; both inodes/fd reads are real.
                tail.path = new
                rotated = tail.poll();self.assertTrue(rotated["rotation_observed"])
                self.assertIn("audit_rotation_handoff_unsealed", rotated["faults"])
                self.assertEqual(c.decode64(rotated["spans"][0]["raw_base64"], 100), b"second\n")
                with old.open("ab") as stream:stream.write(b"late-old\n")
                late = tail.poll();self.assertIn("late_append_to_retired_audit_inode", late["faults"])
                self.assertEqual(c.decode64(late["spans"][0]["raw_base64"], 100), b"late-old\n")
            finally:tail.close()

    def test_actual_copytruncate_is_not_an_empty_healthy_span(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/"audit.log";path.write_bytes(b"initial-existing-record\n")
            tail = p.AuditTail(path)
            try:
                path.write_bytes(b"")
                with self.assertRaisesRegex(p.SourceFault, "copytruncate"):tail.poll()
            finally:tail.close()

    def test_audit_offset_and_cursor_gaps_are_refused_even_with_valid_signature(self):
        first = self.frame(0);second = c.strict_json(self.frame(1))["body"]
        for field in ("audit", "journal"):
            changed = copy.deepcopy(second)
            if field == "audit":changed["audit"]["position_before"]["offset"] += 1
            else:changed["journal"]["cursor_before"] = "missing-cursor"
            chain = self.chain();chain.accept(first)
            with self.assertRaises(ValueError):chain.accept(c.signed_frame(changed, self.key))

    def test_lost_backlog_daemon_pid_reuse_and_counter_reset_stay_unobserved(self):
        first = self.frame(0);parts = list(self.parts(1, lost=2))
        parts[2]["status"]["backlog"] = "4";parts[3]["daemon"]["startticks"] += 1
        second = self.builder.emit(*parts);third = self.frame(2)
        chain = self.chain();chain.accept(first);_, middle = chain.accept(second);_, final = chain.accept(third)
        for reason in ("audit_lost_nonzero", "audit_backlog_nonzero", "audit_daemon_identity_changed"):
            self.assertIn(reason, middle);self.assertIn(reason, final)
        self.assertIn("audit_lost_counter_reset", final)

    def test_first_receipt_waits_for_complete_frame_and_does_not_use_source_time(self):
        wire = self.frame()
        class Delayed(collector.DeadlineTransport):
            last_byte = None
            def read_chunk(self, maximum, timeout_s):
                if self.last_byte is not None:return b""
                time.sleep(.02);self.last_byte = time.perf_counter_ns();return wire
        stream = Delayed()
        with tempfile.TemporaryDirectory() as directory:
            _, admitted = self.capture(directory, stream)
            receipt = admitted.evidence["frames"][0]["receipt"]
            self.assertGreaterEqual(receipt["collector_monotonic_read_return_ns"], stream.last_byte)
            self.assertGreaterEqual(receipt["collector_monotonic_read_return_ns"]-receipt["collector_monotonic_before_ns"], 10_000_000)
            self.assertFalse(receipt["source_timestamp_used_as_receipt"])
            before = admitted.at_receipt(receipt["collector_monotonic_read_return_ns"]-1)
            self.assertEqual(before["frames"], [])

    def test_delayed_future_health_cannot_backfill_first_received_prefix(self):
        first, second = self.frame(0), self.frame(1, lost=7)
        with tempfile.TemporaryDirectory() as directory:
            _, admitted = self.capture(directory, ChunkTransport([first, second]))
            cutoff = admitted.evidence["frames"][0]["receipt"]["collector_monotonic_read_return_ns"]
            early = admitted.at_receipt(cutoff)
            self.assertEqual(len(early["frames"]), 1);self.assertNotIn("audit_lost_nonzero", early["reasons"])
            self.assertIn("audit_lost_nonzero", admitted.at_receipt(10**30)["reasons"])
            self.assertFalse(early["future_frames_or_faults_used"])

    def test_refused_duplicate_suffix_and_partial_frame_bytes_are_retained(self):
        wire = self.frame()
        for payload in (wire+wire, wire+wire[:-1]):
            with self.subTest(complete=payload.endswith(b"\n")), tempfile.TemporaryDirectory() as directory:
                result, admitted = self.capture(directory, io.BytesIO(payload))
                self.assertEqual(result["accepted_prefix_frames"], 1)
                self.assertEqual(result["status"], "refused_or_interrupted_suffix_preserved")
                self.assertTrue(admitted.evidence["refused_suffix_preserved"])
                self.assertEqual((Path(result["manifest"]).parent/"wire.bin").read_bytes(), payload)

    def test_frame_size_cap_refuses_without_silently_dropping_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            result, admitted = self.capture(directory, io.BytesIO(b"x"*(c.MAX_FRAME+1)))
            self.assertEqual(result["accepted_prefix_frames"], 0)
            self.assertEqual(len((Path(result["manifest"]).parent/"wire.bin").read_bytes()), c.MAX_FRAME+1)
            self.assertEqual(admitted.evidence["frames"], [])

    def test_missing_health_stays_unknown_and_empty_stream_does_not_authenticate_a_source(self):
        parts = list(self.parts());parts[2], parts[3] = None, None
        wire = self.builder.emit(*parts)
        with tempfile.TemporaryDirectory() as directory:
            _, admitted = self.capture(directory, io.BytesIO(wire))
            body = admitted.evidence["frames"][0]["body"]
            self.assertIsNone(body["health"]["before"])
            self.assertIn("audit_health_query_unavailable", admitted.at_receipt(10**30)["reasons"])
        with tempfile.TemporaryDirectory() as directory:
            result, admitted = self.capture(directory, io.BytesIO())
            self.assertEqual(result["failure"], "empty_source_stream")
            self.assertFalse(admitted.evidence["source_identity_confirmed_by_admitted_frames"])
            self.assertEqual(admitted.evidence["frames"], [])

    def test_replay_inventory_is_bounded_and_a_refused_verifier_cannot_resume(self):
        first, second = self.frame(0), self.frame(1)
        chain = self.chain();chain.accept(first)
        with mock.patch.object(c, "MAX_CURSOR_IDS", 1):
            with self.assertRaisesRegex(ValueError, "inventory capacity"):chain.accept(second)
        with self.assertRaisesRegex(ValueError, "cannot reconnect"):chain.accept(second)
        chain = self.chain();chain.accept(first);chain.accept(second)
        third = c.strict_json(self.frame(2))["body"]
        third["journal"]["records"][0]["cursor"] = "cursor-1";third["journal"]["cursor_after"] = "cursor-1"
        third["source_closed_watermarks"]["journal_cursor"] = None
        with self.assertRaisesRegex(ValueError, "cursor replay"):chain.accept(c.signed_frame(third, self.key))

    def test_new_inode_cannot_silently_establish_a_later_offset_baseline(self):
        first = self.frame(0);second = c.strict_json(self.frame(1))["body"]
        second["audit"].update(position_before={"device": 1, "inode": 200, "offset": 999},
            position_after={"device": 1, "inode": 200, "offset": 999}, spans=[], rotation_observed=False)
        second["source_closed_watermarks"]["audit_file_position"] = None
        chain = self.chain();chain.accept(first)
        with self.assertRaisesRegex(ValueError, "without delivered rotation boundary"):
            chain.accept(c.signed_frame(second, self.key))

    def test_source_wall_step_is_recomputed_and_wrong_complete_receipt_chunk_refused(self):
        body = c.strict_json(self.frame())["body"]
        body["capture"]["end_epoch_ns"] += 1_000_000_000
        body["faults"] = []  # Claimed producer flags are not the health authority.
        _, diagnostics = self.chain().accept(c.signed_frame(body, self.key))
        self.assertIn("source_wall_monotonic_discontinuity", diagnostics)
        with tempfile.TemporaryDirectory() as directory:
            frame = c.signed_frame(body, self.key)
            result, _ = self.capture(directory, ChunkTransport([frame[:100], frame[100:]]))
            root = Path(result["manifest"]).parent
            entries = [event for event, _ in collector.journal_prefix(root/"receipt-journal.jsonl")]
            next(entry for entry in entries if entry["kind"] == "frame_verdict")["payload"]["first_complete_chunk_event_seq"] = 0
            previous = None;pieces = []
            for entry in entries:
                entry["previous_event_sha256"] = previous
                piece = c.canonical(entry)+b"\n";pieces.append(piece);previous = c.sha(piece)
            receipt_raw = b"".join(pieces);(root/"receipt-journal.jsonl").write_bytes(receipt_raw)
            manifest = c.strict_json((root/"capture.json").read_bytes())
            manifest["files_sha256"]["receipt-journal.jsonl"] = c.sha(receipt_raw)
            manifest_raw = c.canonical(manifest)+b"\n";(root/"capture.json").write_bytes(manifest_raw)
            with self.assertRaisesRegex(ValueError, "final LF"):
                admission.admit_capture(root, c.sha(manifest_raw), enrollment_sha256=c.sha(self.enrollment_raw),
                    public_key_sha256=self.public_pin, collector_source_sha256=c.sha(Path(collector.__file__).read_bytes()), openssl=self.openssl)

    def test_source_and_collector_interframe_clock_steps_are_causal(self):
        first = self.frame(0);parts = list(self.parts(1))
        parts[-1]["start_epoch_ns"] -= 1_000_000_000;parts[-1]["end_epoch_ns"] -= 1_000_000_000
        second_body = c.strict_json(self.builder.emit(*parts))["body"];second_body["faults"] = []
        chain = self.chain();chain.accept(first)
        _, reasons = chain.accept(c.signed_frame(second_body, self.key))
        self.assertIn("source_interframe_wall_monotonic_discontinuity", reasons)
        # Distinct actual read observations, with a wall step between reads.
        samples = [{"epoch_ns": int(e*1e9), "monotonic_ns": int(m*1e9)}for e,m in
            [(100,1),(100.01,1.01),(100.02,1.02),(90,2),(90.01,2.01),(90.02,2.02),(91,3),(91.01,3.01)]]
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(collector, "clock_sample", side_effect=samples):
            _, value = self.capture(directory, ChunkTransport([first,c.signed_frame(second_body,self.key)]))
            early = value.at_receipt(int(1.01e9));late = value.at_receipt(10**30)
            self.assertNotIn("collector_interevent_wall_monotonic_discontinuity",early["reasons"])
            self.assertIn("collector_interevent_wall_monotonic_discontinuity",late["reasons"])

    def test_receipt_is_fsynced_before_verification_and_survives_interruption(self):
        wire = self.frame()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/"capture";fsynced=[];actual_fsync=collector.os.fsync
            def sync(fd):
                info=os.fstat(fd);fsynced.append((info.st_ino,info.st_size));return actual_fsync(fd)
            def interrupted(_self,raw):
                self.assertEqual(raw,wire)
                entries=list(collector.journal_prefix(root/"receipt-journal.jsonl"))
                self.assertEqual(entries[0][0]["kind"],"chunk_received")
                self.assertIn(((root/"wire.bin").stat().st_ino,len(wire)),fsynced)
                self.assertIn(((root/"receipt-journal.jsonl").stat().st_ino,(root/"receipt-journal.jsonl").stat().st_size),fsynced)
                raise KeyboardInterrupt()
            with mock.patch.object(collector.os,"fsync",side_effect=sync),mock.patch.object(c.StreamVerifier,"accept",new=interrupted):
                with self.assertRaises(KeyboardInterrupt):
                    collector.collect_stream(io.BytesIO(wire),root,enrollment_raw=self.enrollment_raw,
                        enrollment_sha256=c.sha(self.enrollment_raw),verifier=self.key)
            self.assertFalse((root/"capture.json").exists())
            original=(root/"receipt-journal.jsonl").read_bytes()
            result=collector.seal_capture(root,recovered=True)
            self.assertEqual((root/"receipt-journal.jsonl").read_bytes(),original)
            value=admission.admit_capture(root,result["manifest_sha256"],enrollment_sha256=c.sha(self.enrollment_raw),
                public_key_sha256=self.public_pin,collector_source_sha256=c.sha(Path(collector.__file__).read_bytes()),openssl=self.openssl)
            self.assertEqual(value.evidence["frames"],[])
            self.assertEqual(value.evidence["unprocessed_received_suffix_bytes"],len(wire))
            self.assertEqual(value.evidence["failure"],"interrupted_capture_completion_unconfirmed")

    def test_real_socket_timeout_preserves_partial_bytes_and_its_known_at(self):
        wire=self.frame();receiver,sender=socket.socketpair()
        try:
            sender.sendall(wire[:100])
            with tempfile.TemporaryDirectory() as directory:
                result=collector.collect_stream(collector.SocketTransport(receiver),Path(directory)/"capture",
                    enrollment_raw=self.enrollment_raw,enrollment_sha256=c.sha(self.enrollment_raw),verifier=self.key,read_deadline_s=.03)
                root=Path(result["manifest"]).parent
                value=admission.admit_capture(root,result["manifest_sha256"],enrollment_sha256=c.sha(self.enrollment_raw),
                    public_key_sha256=self.public_pin,collector_source_sha256=c.sha(Path(collector.__file__).read_bytes()),openssl=self.openssl)
                self.assertEqual(result["failure"],"transport_read_timeout")
                self.assertEqual((root/"wire.bin").read_bytes(),wire[:100])
                events=value.evidence["events"];early=value.at_receipt(events[0]["known_at_collector_monotonic_ns"])
                self.assertNotIn("transport_read_timeout",early["reasons"])
                self.assertIn("transport_read_timeout",value.at_receipt(10**30)["reasons"])
                self.assertTrue(value.evidence["refused_suffix_preserved"])
        finally:receiver.close();sender.close()

    def test_one_chunk_keeps_original_receipt_for_all_complete_frames(self):
        first,second=self.frame(0),self.frame(1)
        with tempfile.TemporaryDirectory()as directory:
            _,value=self.capture(directory,ChunkTransport([first+second]))
            frames=value.evidence["frames"]
            self.assertEqual(frames[0]["receipt"]["collector_monotonic_read_return_ns"],frames[1]["receipt"]["collector_monotonic_read_return_ns"])
            self.assertEqual(len(value.at_receipt(frames[0]["receipt"]["collector_monotonic_read_return_ns"])["frames"]),2)

    def test_no_arbitrary_blocking_readline_and_receipt_bound_covers_frame_budget(self):
        class Blocking:
            def readline(self,_):raise AssertionError("must not enter an unbounded read")
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory)/"capture"
            with self.assertRaisesRegex(ValueError,"bounded binary transport"):
                collector.collect_stream(Blocking(),root,enrollment_raw=self.enrollment_raw,
                    enrollment_sha256=c.sha(self.enrollment_raw),verifier=self.key)
            self.assertFalse(root.exists())
        # At least one chunk + one verdict + a reserved terminal per maximum
        # frame count fit the shared cap. Pathological tiny chunks still have
        # an explicit independently enforced journal capacity.
        self.assertLess(c.MAX_FRAMES*2*c.MAX_RECEIPT_EVENT_BYTES,c.MAX_RECEIPT_JOURNAL_BYTES)

    def test_audit_exception_is_exact_and_logging_membership_change_refuses(self):
        info=SimpleNamespace(st_mode=stat.S_IFDIR|0o775,st_uid=0,st_gid=102)
        p.audit_source_metadata(info,"/var/log")
        with self.assertRaises(p.SourceFault):p.audit_source_metadata(info,"/opt")
        with self.assertRaises(p.SourceFault):p.audit_source_metadata(SimpleNamespace(st_mode=stat.S_IFDIR|0o777,st_uid=0,st_gid=102),"/var/log")
        custody=copy.deepcopy(self.enrollment["audit_custody"])
        custody["identity_files_sha256"]={name:c.sha(b"identity")for name in custody["identity_files_sha256"]}
        group=SimpleNamespace(gr_gid=102,gr_name="syslog",gr_mem=[])
        syslog=SimpleNamespace(pw_name="syslog",pw_uid=101,pw_gid=102)
        actor=SimpleNamespace(pw_name="lab02data",pw_uid=62020,pw_gid=62020)
        groups=SimpleNamespace(getgrnam=lambda _:group,getgrall=lambda:[group])
        users=SimpleNamespace(getpwall=lambda:[syslog,actor],getpwuid=lambda _:actor)
        with mock.patch.dict(sys.modules,{"grp":groups,"pwd":users}),mock.patch.object(p,"protected_file",return_value=b"identity"),mock.patch.object(p.os,"getgrouplist",return_value=[62020],create=True):
            self.assertEqual(p.logging_tcb_snapshot(custody),custody["trusted_syslog_members"])
            users.getpwall=lambda:[syslog,actor,SimpleNamespace(pw_name="unexpected",pw_uid=2000,pw_gid=102)]
            with self.assertRaisesRegex(p.SourceFault,"membership_changed"):p.logging_tcb_snapshot(custody)
            users.getpwall=lambda:[syslog,actor]
            with mock.patch.object(p.os,"getgrouplist",return_value=[62020,102],create=True):
                with self.assertRaisesRegex(p.SourceFault,"attacked_uid_entered"):p.logging_tcb_snapshot(custody)

    def test_actual_writer_binding_refuses_wrong_inode_and_pid_reuse(self):
        state={"writer_inode":42}
        class Proc:
            def __init__(self,path):self.path=path
            def __truediv__(self,name):return Proc(self.path+"/"+str(name))
            def iterdir(self):return[Proc(self.path+"/5")]
            def stat(self):return SimpleNamespace(st_dev=1,st_ino=state["writer_inode"])
            def read_text(self):
                if state.get("reuse_during_flags"):state["writer_inode"]=43
                return"flags:\t01\n"
            @property
            def name(self):return self.path.rsplit("/",1)[-1]
        source=p.RootAuditSource.__new__(p.RootAuditSource)
        daemon={"pid":100,"startticks":20,"exe":"/usr/sbin/auditd"}
        with mock.patch.object(p,"Path",Proc),mock.patch.object(p.os,"fstat",return_value=SimpleNamespace(st_dev=1,st_ino=42)),mock.patch.object(source,"_daemon",return_value=daemon),mock.patch.object(p.os,"O_ACCMODE",3,create=True):
            self.assertEqual(source.bind_writer(99)["writer_fd_numbers"],[5])
            state["writer_inode"]=43
            with self.assertRaisesRegex(p.SourceFault,"not_bound"):source.bind_writer(99)
            state["writer_inode"]=42
            with mock.patch.object(source,"_daemon",side_effect=[daemon,{**daemon,"startticks":21}]):
                with self.assertRaisesRegex(p.SourceFault,"not_bound"):source.bind_writer(99)
            state["writer_inode"],state["reuse_during_flags"]=42,True
            with self.assertRaisesRegex(p.SourceFault,"fd_reuse_race"):source.bind_writer(99)

    def test_receipt_capacity_keeps_unreceipted_raw_tail_unknown(self):
        wire=self.frame()
        with tempfile.TemporaryDirectory()as directory,mock.patch.object(collector,"MAX_RECEIPT_JOURNAL_BYTES",1024):
            result,value=self.capture(directory,io.BytesIO(wire))
            self.assertEqual(result["failure"],"raw_bytes_without_durable_receipt")
            self.assertEqual((Path(result["manifest"]).parent/"wire.bin").read_bytes(),wire)
            self.assertEqual(value.evidence["frames"],[])
            self.assertEqual(value.evidence["unreceipted_wire_suffix_bytes"],len(wire))
            self.assertIn("receipt_journal_capacity",value.at_receipt(10**30)["reasons"])


if __name__ == "__main__":unittest.main()
