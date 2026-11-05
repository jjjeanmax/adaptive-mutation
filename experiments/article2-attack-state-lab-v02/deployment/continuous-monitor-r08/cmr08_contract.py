"""Separate signed raw-monitor foundation; never an attack/coverage oracle.

Enrollment/public-key pins are external operator trust inputs. A signed frame
authenticates an enrolled source key, not an uncompromised host, measured code
execution, complete source behaviour, or the collector's clock. Those distinct
trust assumptions must not be replaced by self-hashes or claimed root flags.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

FRAME_KIND = "cmr08_signed_raw_frame_v1"
BODY_KIND = "cmr08_journal_audit_positions_v1"
ENROLLMENT_KIND = "cmr08_external_operator_enrollment_v2"
AMENDMENT_SHA256 = "18b7bb6865c366f1235010d191b0528ccd60e0cd4d7b555e51bfb5acdb81bb30"
UNIT = "lab02-continuous-monitor-r08.service"
CONFIG = Path("/etc/lab02-continuous-monitor-r08/enrollment.json")
PRIVATE_KEY = CONFIG.with_name("source-signing.key")
PUBLIC_KEY = CONFIG.with_name("source-signing.pub")
CODE = Path("/opt/lab02/continuous-monitor-r08")
MAX_FRAME = 262144
MAX_JOURNAL_BYTES = 65536
MAX_RECORD = 32768
MAX_AUDIT_BYTES = 65536
MAX_RECORDS = 128
MAX_FRAMES = 86400
MAX_CAPTURE_BYTES = 1024 * 1024 * 1024
MAX_CHUNK = 65536
MAX_RECEIPT_EVENTS = MAX_FRAMES * 10 + 32
MAX_RECEIPT_EVENT_BYTES = 1024
# A complete chunk receipt + verification verdict per maximum frame count,
# including their JSONL envelope, plus reserved control/terminal records.
# Pathological fragmentation hits this explicit byte cap before the event cap.
MAX_RECEIPT_JOURNAL_BYTES = (MAX_FRAMES * 2 + 32) * MAX_RECEIPT_EVENT_BYTES
MAX_CURSOR_IDS = 1000000
MAX_AUDIT_INODES = 8
SHA = re.compile(r"[0-9a-f]{64}\Z")
SOURCE_MODULES = {"cmr08_contract.py", "cmr08_producer.py"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:raise ValueError("duplicate JSON field")
            result[key] = value
        return result
    def invalid(_):raise ValueError("nonfinite JSON number")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)


def integer(value, field, *, positive=False):
    if type(value) is not int or value < int(positive):raise ValueError("invalid " + field)
    return value


def token(value, field, maximum=256):
    if not isinstance(value, str) or not 0 < len(value) <= maximum or "\x00" in value:
        raise ValueError("invalid " + field)
    return value


def digest(value, field):
    if not isinstance(value, str) or not SHA.fullmatch(value):raise ValueError("invalid " + field)
    return value


def decode64(value, maximum):
    if not isinstance(value, str) or len(value) > 4 * ((maximum + 2) // 3):
        raise ValueError("base64 size cap")
    try:raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):raise ValueError("invalid base64") from None
    if len(raw) > maximum:raise ValueError("decoded size cap")
    return raw


def protected_metadata(path, *, private=False):
    """Linux runtime custody check, not a remote attestation protocol."""
    path = Path(path)
    if os.name != "posix" or not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical protected Linux path required")
    for item in (path, *path.parents):
        info = item.lstat()
        if item.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("root custody or protected ancestor missing")
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or (private and stat.S_IMODE(info.st_mode) != 0o600)):
        raise ValueError("protected file type/link/size/mode mismatch")
    return info


def protected_file(path, maximum, *, private=False):
    info = protected_metadata(path, private=private)
    if not 0 < info.st_size <= maximum:raise ValueError("protected file size cap")
    path = Path(path)
    return path.read_bytes()


def validate_enrollment(value):
    required = {"schema_version", "kind", "source_id", "asset_id", "public_key_sha256",
                "monitor_code_sha256", "journal_units", "audit_rules_sha256", "audit_config_sha256",
                "monitor_protocol_sha256", "audit_custody"}
    if not isinstance(value, dict) or set(value) != required or type(value["schema_version"]) is not int or value["schema_version"] != 2 or value["kind"] != ENROLLMENT_KIND:
        raise ValueError("closed external monitor enrollment required")
    if value["monitor_protocol_sha256"] != AMENDMENT_SHA256:raise ValueError("frozen monitor amendment pin mismatch")
    token(value["source_id"], "source ID", 128)
    if value["asset_id"] not in {"DMZ", "INTERNAL"}:raise ValueError("unenrolled asset")
    for key in ("public_key_sha256", "audit_rules_sha256", "audit_config_sha256"):digest(value[key], key)
    pins = value["monitor_code_sha256"]
    if not isinstance(pins, dict) or set(pins) != SOURCE_MODULES:raise ValueError("exact source module inventory required")
    for pin in pins.values():digest(pin, "monitor code pin")
    units = value["journal_units"]
    if (not isinstance(units, list) or not 1 <= len(units) <= 8 or len(set(units)) != len(units)
            or any(not isinstance(unit, str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,120}\.service", unit) for unit in units)):
        raise ValueError("bounded enrolled journal units required")
    validate_audit_custody(value["audit_custody"])
    return value


def validate_audit_custody(value):
    required = {"kind", "var_log", "trusted_syslog_members", "attacked_uids", "identity_files_sha256"}
    if (not isinstance(value, dict) or set(value) != required or value["kind"] != "ubuntu_audit_dirfd_writer_v1"
            or value["var_log"] != {"path": "/var/log", "uid": 0, "gid": 102, "mode": 0o775, "group_name": "syslog"}):
        raise ValueError("only exact enrolled Ubuntu /var/log custody exception is supported")
    members = value["trusted_syslog_members"]
    if not isinstance(members, list) or len(members) > 32:raise ValueError("bounded trusted logging TCB membership required")
    names, uids = set(), set()
    for member in members:
        if not isinstance(member, dict) or set(member) != {"name", "uid", "primary_gid"}:
            raise ValueError("exact logging TCB member metadata required")
        token(member["name"], "logging member name", 64)
        integer(member["uid"], "logging member UID");integer(member["primary_gid"], "logging member primary GID")
        if member["name"] in names or member["uid"] in uids:raise ValueError("duplicate logging TCB member")
        names.add(member["name"]);uids.add(member["uid"])
    attacked = value["attacked_uids"]
    if (not isinstance(attacked, list) or not 1 <= len(attacked) <= 16 or len(set(attacked)) != len(attacked)
            or any(type(uid) is not int or uid <= 0 for uid in attacked) or uids & set(attacked)):
        raise ValueError("attacked UIDs must be outside the trusted logging group")
    pins = value["identity_files_sha256"]
    if not isinstance(pins, dict) or set(pins) != {"/etc/group", "/etc/passwd", "/etc/nsswitch.conf"}:
        raise ValueError("protected local identity configuration pins required")
    for pin in pins.values():digest(pin, "identity configuration pin")
    return value


class OpenSSLSourceKey:
    """Only Ed25519 frame signing/verification; never generates or copies keys."""
    def __init__(self, openssl, public_key, expected_public_sha256, *, private_key=None):
        self.openssl, self.public_key = str(openssl), Path(public_key)
        self.private_key = None if private_key is None else Path(private_key)
        raw = self.public_key.read_bytes()
        if not 0 < len(raw) <= 4096 or sha(raw) != expected_public_sha256:
            raise ValueError("external public-key pin mismatch")
        self._public_raw = raw
        result = subprocess.run([self.openssl, "pkey", "-pubin", "-outform", "DER"],
            input=raw, capture_output=True, timeout=5, check=False)
        if result.returncode or len(result.stdout) != 44 or result.stdout[:12] != bytes.fromhex("302a300506032b6570032100"):
            raise ValueError("dedicated Ed25519 source public key required")

    def _operation(self, body, signature=None):
        # Ed25519 one-shot OpenSSL needs a seekable input. Temporary files
        # contain public signatures and protected raw evidence, never keys.
        body_fd, body_name = tempfile.mkstemp(prefix="cmr08-body-")
        signature_name, public_name = None, None
        try:
            with os.fdopen(body_fd, "wb") as stream:stream.write(body)
            args = [self.openssl, "pkeyutl", "-rawin", "-in", body_name]
            if signature is None:
                if self.private_key is None:raise ValueError("no source signer supplied")
                args += ["-sign", "-inkey", str(self.private_key)]
            else:
                fd, signature_name = tempfile.mkstemp(prefix="cmr08-signature-")
                with os.fdopen(fd, "wb") as stream:stream.write(signature)
                fd, public_name = tempfile.mkstemp(prefix="cmr08-public-")
                with os.fdopen(fd, "wb") as stream:stream.write(self._public_raw)
                args += ["-verify", "-pubin", "-inkey", public_name, "-sigfile", signature_name]
            result = subprocess.run(args, capture_output=True, timeout=5, check=False)
            if result.returncode:raise ValueError("source frame signature rejected")
            if signature is None and len(result.stdout) != 64:raise ValueError("invalid Ed25519 signature length")
            return result.stdout
        finally:
            Path(body_name).unlink(missing_ok=True)
            if signature_name:Path(signature_name).unlink(missing_ok=True)
            if public_name:Path(public_name).unlink(missing_ok=True)

    def sign(self, body):
        return self._operation(body)

    def verify(self, body, signature):
        if len(signature) != 64:raise ValueError("invalid source signature length")
        self._operation(body, signature)


def signed_frame(body, signer):
    raw = canonical(body)
    envelope = {"schema_version": 1, "kind": FRAME_KIND, "body": body,
        "body_sha256": sha(raw), "signature_base64": base64.b64encode(signer.sign(raw)).decode("ascii")}
    wire = canonical(envelope) + b"\n"
    if len(wire) > MAX_FRAME:raise ValueError("frame size cap; no raw records silently dropped")
    return wire


def verify_frame(wire, verifier, enrollment_raw):
    if not isinstance(wire, bytes) or not 0 < len(wire) <= MAX_FRAME or not wire.endswith(b"\n"):
        raise ValueError("complete bounded LF frame required")
    envelope = strict_json(wire)
    if (not isinstance(envelope, dict) or set(envelope) != {"schema_version", "kind", "body", "body_sha256", "signature_base64"}
            or type(envelope["schema_version"]) is not int or envelope["schema_version"] != 1 or envelope["kind"] != FRAME_KIND or canonical(envelope) + b"\n" != wire):
        raise ValueError("exact canonical signed frame required")
    body = envelope["body"];raw = canonical(body)
    if sha(raw) != envelope["body_sha256"]:raise ValueError("frame body digest mismatch")
    verifier.verify(raw, decode64(envelope["signature_base64"], 64))
    enrollment = validate_enrollment(strict_json(enrollment_raw))
    required = {"schema_version", "kind", "source_id", "asset_id", "enrollment_sha256", "stream_id", "seq",
                "previous_frame_sha256", "identity", "capture", "journal", "audit", "health", "faults", "source_closed_watermarks"}
    if (not isinstance(body, dict) or set(body) != required or type(body["schema_version"]) is not int or body["schema_version"] != 1 or body["kind"] != BODY_KIND
            or body["source_id"] != enrollment["source_id"] or body["asset_id"] != enrollment["asset_id"]
            or body["enrollment_sha256"] != sha(enrollment_raw)):
        raise ValueError("signed source/enrollment binding mismatch")
    token(body["stream_id"], "stream ID", 128);integer(body["seq"], "sequence")
    if body["previous_frame_sha256"] is not None:digest(body["previous_frame_sha256"], "previous frame")
    identity = body["identity"]
    if (not isinstance(identity, dict) or set(identity) != {"boot_id", "machine_id_sha256", "pid", "startticks", "uid", "unit", "invocation_id", "code_sha256"}
            or type(identity["uid"]) is not int or identity["uid"] != 0 or identity["unit"] != UNIT or identity["code_sha256"] != enrollment["monitor_code_sha256"]):
        raise ValueError("enrolled monitor identity claims differ")
    for field in ("boot_id", "invocation_id"):token(identity[field], field, 128)
    digest(identity["machine_id_sha256"], "machine identity")
    for field in ("pid", "startticks"):integer(identity[field], field, positive=True)
    capture = body["capture"]
    if not isinstance(capture, dict) or set(capture) != {"start_monotonic_ns", "end_monotonic_ns", "start_epoch_ns", "end_epoch_ns"}:
        raise ValueError("raw source clock brackets required")
    for field, value in capture.items():integer(value, field, positive=True)
    if capture["end_monotonic_ns"] < capture["start_monotonic_ns"]:raise ValueError("source monotonic clock reversal")
    faults = body["faults"]
    if not isinstance(faults, list) or len(faults) > 32 or len(set(faults)) != len(faults):raise ValueError("bounded unique diagnostics required")
    for fault in faults:token(fault, "fault", 128)
    validate_positions(body, enrollment)
    return body


def _position(value):
    if not isinstance(value, dict) or set(value) != {"device", "inode", "offset"}:
        raise ValueError("exact physical audit position required")
    for key in value:integer(value[key], "audit " + key, positive=key == "inode")
    return value["device"], value["inode"]


def validate_positions(body, enrollment):
    journal, audit = body["journal"], body["audit"]
    if not isinstance(journal, dict) or set(journal) != {"cursor_before", "cursor_after", "records", "caught_up", "faults"}:
        raise ValueError("exact journal cursor payload required")
    for field in ("cursor_before", "cursor_after"):
        if journal[field] is not None:token(journal[field], field, 4096)
    if type(journal["caught_up"]) is not bool or not isinstance(journal["records"], list) or len(journal["records"]) > MAX_RECORDS:
        raise ValueError("bounded raw journal inventory required")
    if len(canonical(journal["records"])) > MAX_JOURNAL_BYTES + 256:raise ValueError("journal byte cap")
    cursors = set()
    for row in journal["records"]:
        if not isinstance(row, dict) or set(row) != {"cursor", "realtime_us", "monotonic_us", "boot_id", "fields_base64"}:
            raise ValueError("raw journal metadata layout mismatch")
        token(row["cursor"], "raw journal cursor", 4096)
        if row["cursor"] in cursors:raise ValueError("duplicate raw journal cursor")
        cursors.add(row["cursor"])
        integer(row["realtime_us"], "journal realtime", positive=True)
        integer(row["monotonic_us"], "journal monotonic", positive=True)
        if (row["boot_id"] != body["identity"]["boot_id"].replace("-", "")
                or row["monotonic_us"] * 1000 > body["capture"]["end_monotonic_ns"]):
            raise ValueError("journal boot/monotonic source binding mismatch")
        if not isinstance(row["fields_base64"], list) or len(row["fields_base64"]) > 256:
            raise ValueError("bounded journal fields required")
        raw_fields = [decode64(value, MAX_RECORD) for value in row["fields_base64"]]
        if sum(map(len, raw_fields)) > MAX_RECORD:raise ValueError("raw journal record byte cap")
        fields = {}
        for field in raw_fields:
            name, separator, value = field.partition(b"=")
            if not separator or not re.fullmatch(rb"[A-Z_][A-Z0-9_]*", name):raise ValueError("invalid raw journal field")
            fields.setdefault(name, []).append(value)
        if (fields.get(b"_BOOT_ID") != [row["boot_id"].encode()]
                or len(fields.get(b"_SYSTEMD_UNIT", [])) != 1
                or fields[b"_SYSTEMD_UNIT"][0].decode("ascii") not in enrollment["journal_units"]):
            raise ValueError("raw journal trusted scope/boot fields mismatch")
    expected = journal["records"][-1]["cursor"] if journal["records"] else journal["cursor_before"]
    if journal["cursor_after"] != expected:raise ValueError("journal end cursor differs from delivered records")
    if not isinstance(audit, dict) or set(audit) != {"position_before", "position_after", "spans", "at_observed_eof", "rotation_observed", "faults"}:
        raise ValueError("exact audit position payload required")
    _position(audit["position_before"]);_position(audit["position_after"])
    if (type(audit["at_observed_eof"]) is not bool or type(audit["rotation_observed"]) is not bool
            or not isinstance(audit["spans"], list) or len(audit["spans"]) > 6):
        raise ValueError("bounded audit span inventory required")
    total = 0
    for span in audit["spans"]:
        if not isinstance(span, dict) or set(span) != {"device", "inode", "offset", "end_offset", "raw_base64"}:
            raise ValueError("exact audit byte span required")
        _position({key: span[key] for key in ("device", "inode", "offset")})
        integer(span["end_offset"], "audit end offset")
        raw = decode64(span["raw_base64"], MAX_AUDIT_BYTES);total += len(raw)
        if not raw or span["end_offset"] - span["offset"] != len(raw):raise ValueError("audit bytes differ from physical span")
    if total > MAX_AUDIT_BYTES:raise ValueError("audit aggregate byte cap")
    for value in (journal["faults"], audit["faults"]):
        if not isinstance(value, list) or len(value) > 32 or len(value) != len(set(value)):raise ValueError("invalid source diagnostics")
        for code in value:token(code, "source diagnostic", 128)
    health = body["health"]
    if not isinstance(health, dict) or set(health) != {"before", "after"}:raise ValueError("audit health brackets required")
    for snapshot in health.values():
        if snapshot is None:continue  # Missing query is unknown, never zero counters.
        if not isinstance(snapshot, dict) or set(snapshot) != {"status", "daemon", "rules_sha256", "config_sha256", "faults"}:
            raise ValueError("audit health snapshot layout mismatch")
        if not isinstance(snapshot["status"], dict):raise ValueError("actual audit status fields required")
        if (not isinstance(snapshot["faults"], list) or len(snapshot["faults"]) > 32
                or len(snapshot["faults"]) != len(set(snapshot["faults"]))):
            raise ValueError("bounded audit query diagnostics required")
        for fault in snapshot["faults"]:token(fault, "audit query diagnostic", 128)
        for field in ("pid", "enabled", "lost", "backlog"):
            if not isinstance(snapshot["status"].get(field), str) or not snapshot["status"][field].isdigit():
                raise ValueError("actual numeric audit status required")
        for field in ("rules_sha256", "config_sha256"):digest(snapshot[field], field)
        daemon = snapshot["daemon"]
        if daemon is not None:
            if not isinstance(daemon, dict) or set(daemon) != {"pid", "startticks", "exe"}:raise ValueError("audit daemon identity layout mismatch")
            integer(daemon["pid"], "audit daemon PID", positive=True);integer(daemon["startticks"], "audit daemon startticks", positive=True)
            token(daemon["exe"], "audit daemon executable", 512)
            if daemon["pid"] != int(snapshot["status"]["pid"]):raise ValueError("audit daemon PID correspondence mismatch")
    watermarks = body["source_closed_watermarks"]
    if (not isinstance(watermarks, dict) or set(watermarks) != {"journal_cursor", "audit_file_position", "source_time_complete_through", "semantics"}
            or watermarks["source_time_complete_through"] is not None
            or watermarks["semantics"] != "observed_physical_log_positions_not_complete_source_behaviour"
            or watermarks["journal_cursor"] not in (None, journal["cursor_after"])
            or watermarks["audit_file_position"] not in (None, audit["position_after"])):
        raise ValueError("physical positions cannot claim a complete behaviour-time watermark")


class StreamVerifier:
    """Exact authenticated delivery chain, with separate conservative faults."""
    def __init__(self, verifier, enrollment_raw):
        self.verifier, self.enrollment_raw = verifier, enrollment_raw
        self.enrollment = validate_enrollment(strict_json(enrollment_raw))
        self.previous, self.sequence, self.identity, self.stream = None, 0, None, None
        self.cursor, self.audit_offsets, self.last_end, self.last_health = None, {}, None, None
        self.last_end_epoch = None
        self.active_audit_position = None
        self.failed, self.seen_cursors = False, set()
        self.faults = {"source_behaviour_completeness_not_proved", "continuous_state_path_not_observable"}

    def accept(self, wire):
        if self.failed:raise ValueError("refused stream cannot reconnect; start a new explicit capture")
        try:return self._accept(wire)
        except Exception:
            self.failed = True;raise

    def _accept(self, wire):
        body = verify_frame(wire, self.verifier, self.enrollment_raw)
        if body["seq"] != self.sequence or body["previous_frame_sha256"] != self.previous:
            raise ValueError("frame gap/duplicate/replay/predecessor mismatch")
        if self.identity is None:
            self.identity, self.stream = canonical(body["identity"]), body["stream_id"]
            self.cursor = body["journal"]["cursor_before"]
        if canonical(body["identity"]) != self.identity or body["stream_id"] != self.stream:
            raise ValueError("boot/process/invocation restart cannot silently reconnect a stream")
        if self.last_end is not None and body["capture"]["start_monotonic_ns"] < self.last_end:
            raise ValueError("source frame monotonic clock reversal")
        journal, audit = body["journal"], body["audit"]
        if journal["cursor_before"] != self.cursor:raise ValueError("journal cursor delivery gap")
        new_cursors = {row["cursor"] for row in journal["records"]}
        if self.seen_cursors & new_cursors:raise ValueError("journal cursor replay")
        if len(self.seen_cursors) + len(new_cursors) > MAX_CURSOR_IDS:raise ValueError("journal replay inventory capacity")
        known_before = _position(audit["position_before"])
        if self.active_audit_position is not None and audit["position_before"] != self.active_audit_position:
            raise ValueError("active audit inode/offset changed without delivered rotation boundary")
        if known_before in self.audit_offsets and self.audit_offsets[known_before] != audit["position_before"]["offset"]:
            raise ValueError("audit byte offset gap/truncate")
        self.audit_offsets.setdefault(known_before, audit["position_before"]["offset"])
        for span in audit["spans"]:
            key = span["device"], span["inode"]
            if span["offset"] != self.audit_offsets.get(key, 0):raise ValueError("audit byte span gap/overlap/truncate")
            self.audit_offsets[key] = span["end_offset"]
        after_key = _position(audit["position_after"])
        self.audit_offsets.setdefault(after_key, 0)
        if self.audit_offsets[after_key] != audit["position_after"]["offset"]:
            raise ValueError("audit watermark does not match delivered bytes")
        if len(self.audit_offsets) > MAX_AUDIT_INODES:raise ValueError("audit inode inventory capacity")
        faults = set(body["faults"] + journal["faults"] + audit["faults"])
        if audit["rotation_observed"] or known_before != after_key:faults.add("audit_rotation_handoff_unsealed")
        for snapshot in body["health"].values():
            if snapshot is None:
                faults.add("audit_health_query_unavailable");continue
            status = snapshot["status"]
            if status["enabled"] not in {"1", "2"} or snapshot["daemon"] is None:faults.add("audit_disabled_or_daemon_missing")
            if int(status["lost"]):faults.add("audit_lost_nonzero")
            if int(status["backlog"]):faults.add("audit_backlog_nonzero")
            for field, target in (("rules_sha256", "audit_rules_sha256"), ("config_sha256", "audit_config_sha256")):
                if snapshot[field] != self.enrollment[target]:faults.add("audit_protected_configuration_changed")
        initial, final = body["health"]["before"], body["health"]["after"]
        if ((initial is not None and final is not None and initial["daemon"] != final["daemon"])
                or (self.last_health is not None and initial is not None and self.last_health["daemon"] != initial["daemon"])):
            faults.add("audit_daemon_identity_changed")
        if ((initial is not None and final is not None and int(final["status"]["lost"]) < int(initial["status"]["lost"]))
                or (self.last_health is not None and initial is not None and int(initial["status"]["lost"]) < int(self.last_health["status"]["lost"]))):
            faults.add("audit_lost_counter_reset")
        wall = body["capture"]["end_epoch_ns"] - body["capture"]["start_epoch_ns"]
        mono = body["capture"]["end_monotonic_ns"] - body["capture"]["start_monotonic_ns"]
        if abs(wall - mono) > 50_000_000:faults.add("source_wall_monotonic_discontinuity")
        if self.last_end is not None:
            wall_gap = body["capture"]["start_epoch_ns"] - self.last_end_epoch
            mono_gap = body["capture"]["start_monotonic_ns"] - self.last_end
            if abs(wall_gap - mono_gap) > 50_000_000:faults.add("source_interframe_wall_monotonic_discontinuity")
        self.faults.update(faults)
        self.previous, self.sequence = sha(wire), self.sequence + 1
        self.cursor, self.last_end, self.last_health = journal["cursor_after"], body["capture"]["end_monotonic_ns"], final
        self.active_audit_position = dict(audit["position_after"])
        self.last_end_epoch = body["capture"]["end_epoch_ns"]
        self.seen_cursors.update(new_cursors)
        return body, sorted(self.faults)
