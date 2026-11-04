"""Fail-closed conversion of trusted native journal + independent Linux audit.

Controller requests/results are never accepted as native evidence. Raw journal,
audit, process snapshots and clock measurements remain separate artifacts.
"""
from __future__ import annotations

from collections import defaultdict
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import shlex

from contract import (ASSETS, CODE, CONFIG, FIXTURE, MAX_FIXTURE, PORT, PRODUCER,
                      SESSION_SECONDS, UNIT, connection_id, digest, finite_epoch)

AUDIT_KEY = "lab02_native_uid"
AUDIT_HEADER = re.compile(r"\btype=(\w+)\s+msg=audit\((\d+\.\d+):(\d+)\):\s*(.*)")
# This deployment is explicitly x86_64. Other architectures require review.
SYSCALLS = {0: "read", 42: "connect", 43: "accept", 49: "bind", 59: "execve",
            63: "uname", 257: "openat", 288: "accept4", 322: "execveat"}
OPERATIONS = {"execution_context", "discovery_action", "remote_connection",
              "authentication", "session_open", "fixture_read", "response_queued"}
ACTION_TIMES = {"started_epoch", "completed_epoch", "started_monotonic_ns", "completed_monotonic_ns"}
# Linux audit uses coarse realtime at syscall ENTRY. Worst supported timer tick
# (HZ>=100) is 10ms plus 1ms audit decimal serialization. This is a one-sided
# timestamp uncertainty interval, never a shift of a native/audit timestamp.
AUDIT_ENTRY_UNCERTAINTY_S = .011


def parse_audit(lines: list[str]) -> list[dict]:
    """Parse raw audit groups, retaining full source bytes and kernel serial IDs."""
    groups = defaultdict(list)
    byte_offset = 0
    for line_index, line in enumerate(lines):
        line_start = byte_offset
        byte_offset += len(line.encode("utf-8")) + 1
        found = AUDIT_HEADER.search(line)
        if found:
            kind, epoch, serial, body = found.groups()
            fields = {}
            # auditd ENRICHED appends interpreted names after ASCII GS. Parse
            # kernel fields only; retain the complete original line for proof.
            for token in shlex.split(body.split("\x1d", 1)[0]):
                if "=" in token:
                    key, value = token.split("=", 1)
                    fields[key] = value
            groups[(epoch, serial)].append({"type": kind, "fields": fields, "raw": line,
                                           "capture_line_index": line_index,
                                           "capture_byte_start": line_start, "capture_byte_end": byte_offset})
    result = []
    for (epoch, serial), records in groups.items():
        syscalls = [r["fields"] for r in records if r["type"] == "SYSCALL"]
        if len(syscalls) != 1:
            continue
        call = syscalls[0]
        if call.get("arch") != "c000003e" or call.get("key") != AUDIT_KEY:
            continue
        try:
            syscall = SYSCALLS[int(call["syscall"])]
            result.append({"id": f"audit:{epoch}:{serial}", "epoch": float(epoch),
                           "serial": int(serial),
                           "capture_byte_start": min(row["capture_byte_start"] for row in records),
                           "capture_byte_end": max(row["capture_byte_end"] for row in records),
                           "syscall": syscall, "pid": int(call["pid"]),
                           "uid": int(call["uid"]), "success": call.get("success") == "yes",
                           "exit": int(call["exit"]), "call": call, "records": records})
        except (KeyError, ValueError):
            continue
    return result


def sockaddr(record: dict) -> tuple[str, int] | None:
    values = [row["fields"].get("saddr") for row in record["records"] if row["type"] == "SOCKADDR"]
    if len(values) != 1:
        return None
    try:
        raw = bytes.fromhex(values[0])
        if len(raw) < 8 or raw[:2] != b"\x02\x00":
            return None
        return str(ipaddress.IPv4Address(raw[4:8])), int.from_bytes(raw[2:4], "big")
    except (TypeError, ValueError):
        return None


def clock_calibration(value: dict, asset: str, boot: str) -> dict:
    """Reference bounds are measured BEFORE/AFTER querying that node's clock.

    No observation receipt timestamp participates in the offset. Drift/clock
    steps between calibrations must fit the measured common interval; otherwise
    conversion refuses. Both endpoint measurements bracket the experiment.
    """
    required = {"schema_version", "asset_id", "boot_id", "method", "samples",
                "valid_raw_start_epoch", "valid_raw_end_epoch"}
    if (not isinstance(value, dict) or set(value) != required or value["schema_version"] != 1
            or value["asset_id"] != asset or value["boot_id"].replace("-", "") != boot.replace("-", "")
            or value["method"] != "reference-bracketed-native-clock"):
        raise ValueError("explicit boot-specific measured clock calibration required")
    samples = value["samples"]
    if not isinstance(samples, list) or not 2 <= len(samples) <= 32:
        raise ValueError("clock measurements must bracket the run")
    intervals, native = [], []
    for sample in samples:
        if not isinstance(sample, dict) or set(sample) != {"reference_before_epoch", "native_epoch", "reference_after_epoch"}:
            raise ValueError("invalid clock measurement fields")
        before, raw, after = (finite_epoch(sample[key]) for key in
                              ("reference_before_epoch", "native_epoch", "reference_after_epoch"))
        if not 0 <= after - before <= 0.25:
            raise ValueError("clock query interval is reversed or too uncertain")
        intervals.append((before - raw, after - raw))
        native.append(raw)
    lower = max(pair[0] for pair in intervals)
    upper = min(pair[1] for pair in intervals)
    start, end = (finite_epoch(value[key]) for key in ("valid_raw_start_epoch", "valid_raw_end_epoch"))
    if lower > upper or not min(native) <= start <= end <= max(native) or end - start > 300:
        raise ValueError("clock step/drift or unbracketed observation interval")
    return {"offset_s": (lower + upper) / 2, "uncertainty_s": (upper - lower) / 2,
            "valid_raw_start_epoch": start, "valid_raw_end_epoch": end,
            "sha256": digest(value)}


def validate_journal(row: dict, enrollment: dict) -> dict:
    for key in ("__CURSOR", "__REALTIME_TIMESTAMP", "_BOOT_ID", "_PID", "_UID", "_SYSTEMD_UNIT", "MESSAGE"):
        if key not in row or not isinstance(row[key], str) or not row[key]:
            raise ValueError("trusted native journald metadata is missing")
    if (row["_SYSTEMD_UNIT"] != UNIT or int(row["_UID"]) != enrollment["uid"]
            or row.get("SYSLOG_IDENTIFIER") != "lab02-native-state"):
        raise ValueError("journal sender unit/UID is not enrolled")
    event = json.loads(row["MESSAGE"])
    base = {"schema_version", "producer", "boot_id", "pid", "start_ticks", "process_ref",
            "session_id", "operation", "result", "occurred_epoch", "monotonic_ns", "socket"}
    if (not isinstance(event, dict) or not base <= set(event) or event["schema_version"] != 1
            or event["producer"] != PRODUCER or event["operation"] not in OPERATIONS
            or event["result"] not in {"success", "failure"}):
        raise ValueError("invalid native producer record")
    extras = {"execution_context": set(),
              "discovery_action": ACTION_TIMES | {"discovery", "inventory"},
              "remote_connection": {"remote_socket", "connection_id", "auth_session_id", "target_asset_id",
                                    "connect_started_epoch", "connect_completed_epoch"},
              "authentication": {"peer_certificate_sha256", "tls_version"} if event["result"] == "success" else {"reason"},
              "session_open": {"connection_id", "auth_session_id"},
              "fixture_read": ACTION_TIMES | {"fixture"},
              "response_queued": {"application_bytes_queued", "transport_delivery_proven"}}
    if set(event) != base | extras[event["operation"]]:
        raise ValueError("unknown native fields; controller/scenario/state labels are not observation evidence")
    if event["operation"] == "response_queued" and (event["transport_delivery_proven"] is not False
            or type(event["application_bytes_queued"]) is not int
            or not 0 < event["application_bytes_queued"] <= 8192):
        raise ValueError("queue outcome cannot claim remote delivery or unbounded bytes")
    if (type(event["pid"]) is not int or type(event["start_ticks"]) is not int
            or event["pid"] != int(row["_PID"]) or event["start_ticks"] <= 0
            or event["process_ref"] != f'{event["pid"]}:{event["start_ticks"]}'
            or event["boot_id"].replace("-", "") != row["_BOOT_ID"].replace("-", "")
            or not re.fullmatch(r"[0-9a-f]{64}", event["session_id"])):
        raise ValueError("process/session identity disagrees with native journal credentials")
    epoch = finite_epoch(event["occurred_epoch"])
    journal_epoch = int(row["__REALTIME_TIMESTAMP"]) / 1e6
    if not 0 <= journal_epoch - epoch <= 10.0:
        raise ValueError("producer time is outside the bounded native journal delay")
    if type(event["monotonic_ns"]) is not int or event["monotonic_ns"] <= 0:
        raise ValueError("native monotonic time is missing")
    channel = event["socket"]
    if not isinstance(channel, dict) or set(channel) != {"client", "server"}:
        raise ValueError("actual native socket tuple required")
    client, server = channel["client"], channel["server"]
    if (not isinstance(client, list) or not isinstance(server, list) or len(client) != 2 or len(server) != 2
            or server != [ASSETS[enrollment["asset_id"]], PORT]
            or type(client[1]) is not int or not 0 < client[1] < 65536):
        raise ValueError("socket is not the separately enrolled native data-plane port")
    ipaddress.IPv4Address(client[0])
    connection_id(tuple(client), tuple(server))
    return event


def matching_audit(audits: list[dict], event: dict, enrollment: dict, syscall: str,
                   *, start: float | None = None, end: float | None = None) -> list[dict]:
    low = event["occurred_epoch"] - SESSION_SECONDS - 2 if start is None else start
    high = event["occurred_epoch"] + .01 if end is None else end
    # The kernel's entry stamp may be the previous timer tick. Match an
    # intersecting [stamp,stamp+11ms] bucket; do not accept a stamp after the
    # actual action ends. Multiple candidate syscalls still cause refusal.
    if start is not None:
        low -= AUDIT_ENTRY_UNCERTAINTY_S + 1e-6
    else:
        low -= .01
    if end is not None:
        high += 1e-6
    else:
        high += .01
    return [row for row in audits if row["pid"] == event["pid"] and row["uid"] == enrollment["uid"]
            and row["success"] and row["syscall"] == syscall and low <= row["epoch"] <= high]


def execution_proof(audits: list[dict], event: dict, enrollment: dict) -> dict:
    candidates = matching_audit(audits, event, enrollment, "execve")
    selected = []
    for candidate in candidates:
        args = [row["fields"] for row in candidate["records"] if row["type"] == "EXECVE"]
        if len(args) != 1:
            continue
        argv = args[0]
        if (candidate["call"].get("exe") != enrollment["python_executable"]
                or argv.get("argc") != "5" or argv.get("a0") != enrollment["python_executable"]
                or argv.get("a1") != str(CODE / "service.py") or argv.get("a2") != "worker"
                or argv.get("a3") != "--fd" or not str(argv.get("a4", "")).isdigit()):
            continue
        # Independently audited exec must agree with actual /proc startticks
        # reported under the trusted worker PID. PID reuse/old exec is refused.
        age = event["monotonic_ns"] / 1e9 - event["start_ticks"] / enrollment["clock_ticks"]
        implied_start = event["occurred_epoch"] - age
        if 0 <= age <= SESSION_SECONDS + 3 and abs(candidate["epoch"] - implied_start) <= .25:
            selected.append(candidate)
    if len(selected) != 1:
        raise ValueError("one independently audited worker EXECVE matching PID/startticks is required")
    return selected[0]


def action_proof(audits: list[dict], event: dict, enrollment: dict) -> list[dict]:
    start, end = (finite_epoch(event[key]) for key in ("started_epoch", "completed_epoch"))
    if not 0 <= end - start <= 1.0 or not end <= event["occurred_epoch"] <= end + .5:
        raise ValueError("action interval is invalid")
    if event["operation"] == "discovery_action":
        candidates = matching_audit(audits, event, enrollment, "uname", start=start, end=end)
        if event.get("discovery") != "uname" or len(candidates) != 1:
            raise ValueError("discovery requires one independently successful uname syscall")
        return candidates
    fixture = event.get("fixture", {})
    if (set(fixture) != {"path", "device", "inode", "fd", "bytes_read", "sha256"}
            or fixture["path"] != str(FIXTURE) or fixture["sha256"] != enrollment["fixture_sha256"]
            or any(type(fixture[key]) is not int or fixture[key] < 0 for key in ("device", "inode", "fd"))
            or type(fixture["bytes_read"]) is not int or not 0 < fixture["bytes_read"] <= MAX_FIXTURE):
        raise ValueError("fixture read exceeds the enrolled fixed artifact")
    # Linux dev_t encoding; kept portable for offline projection on Windows.
    device = fixture["device"]
    major = ((device >> 8) & 0xfff) | ((device >> 32) & ~0xfff)
    minor = (device & 0xff) | ((device >> 12) & ~0xff)
    def same_device(value):
        try:
            return tuple(int(part, 16) for part in value.split(":")) == (major, minor)
        except (AttributeError, ValueError):
            return False
    opened = []
    for row in matching_audit(audits, event, enrollment, "openat", start=start, end=end):
        paths = [item["fields"] for item in row["records"] if item["type"] == "PATH"]
        if row["exit"] == fixture["fd"] and any(path.get("name") == str(FIXTURE)
                and path.get("inode") == str(fixture["inode"]) and same_device(path.get("dev")) for path in paths):
            opened.append(row)
    reads = [row for row in matching_audit(audits, event, enrollment, "read", start=start, end=end)
             if int(row["call"].get("a0", "-1"), 16) == fixture["fd"]
             and row["exit"] == fixture["bytes_read"]]
    if len(opened) != 1 or len(reads) != 1 or opened[0]["epoch"] > reads[0]["epoch"]:
        raise ValueError("independent audit must prove the fixed file open and actual byte read")
    return opened + reads


def captured_accept_proof(audits: list[dict], execution: dict, event: dict, enrollment: dict,
                          capture_context: dict | None) -> dict:
    """A blocking accept's entry can be old; its RETURN record is in this slice.

    Require actual parent PID/exe/UID, exact accepted peer and inherited fd,
    successful return, and both serial and physical byte order before child
    exec. The independently pinned root capture supplies the log-slice bounds.
    """
    if not isinstance(capture_context, dict):
        raise ValueError("target accepted socket requires the independent root audit capture slice")
    try:
        start, end = capture_context["audit_start_offset"], capture_context["audit_end_offset"]
        audit_bytes = next(item["bytes"] for item in capture_context["artifacts"] if item["path"] == "audit.log")
        capture_start, capture_end = capture_context["native_start_epoch"], capture_context["native_end_epoch"]
        valid = (capture_context["schema_version"] == 1 and capture_context["collector"] == "root-native-journal-audit-v1"
                 and capture_context["asset_id"] == enrollment["asset_id"]
                 and capture_context["boot_id"].replace("-", "") == event["boot_id"].replace("-", "")
                 and type(start) is int and type(end) is int and 0 <= start < end and end - start == audit_bytes
                 and capture_start <= event["occurred_epoch"] <= capture_end
                 and 0 <= execution["capture_byte_start"] < execution["capture_byte_end"] <= audit_bytes)
    except (KeyError, TypeError, StopIteration):
        valid = False
    if not valid:
        raise ValueError("target accepted socket capture slice/boot/bounds are invalid")
    argv = next(row["fields"] for row in execution["records"] if row["type"] == "EXECVE")
    inherited_fd = int(argv["a4"])
    parent = int(execution["call"].get("ppid", "-1"))
    peer = tuple(event["socket"]["client"])
    candidates = [item for item in audits if item["uid"] == enrollment["uid"]
                  and item["pid"] == parent and item["call"].get("exe") == enrollment["python_executable"]
                  and item["success"] and item["syscall"] in {"accept", "accept4"}
                  and item["exit"] == inherited_fd and inherited_fd >= 3 and sockaddr(item) == peer
                  and item["serial"] < execution["serial"]
                  and 0 <= item["capture_byte_start"] < item["capture_byte_end"] <= execution["capture_byte_start"]]
    if len(candidates) != 1:
        raise ValueError("target requires its parent's independently audited actual accepted socket")
    return candidates[0]


def project(rows: list[dict], audits: list[dict], enrollment: dict, calibration: dict,
            *, include_collection: bool = False, capture_context: dict | None = None) -> tuple[list[dict], list[dict]]:
    """Return core-admissible q3/q4 facts and separate raw proof/read receipts.

    Every output requires independently audited execution. Local collection is
    opt-in for a separately reviewed collection contract, never remote delivery.
    Unknown producer records and missing/ambiguous audit evidence fail closed.
    """
    if (set(enrollment) != {"asset_id", "uid", "python_executable", "clock_ticks", "fixture_sha256", "allowed_peers"}
            or enrollment["asset_id"] not in ASSETS or enrollment["uid"] < 100
            or not isinstance(enrollment["clock_ticks"], int) or enrollment["clock_ticks"] <= 0):
        raise ValueError("explicit native producer enrollment required")
    validated = [(row, validate_journal(row, enrollment)) for row in rows]
    authentications = defaultdict(list)
    for _, event in validated:
        if event["operation"] == "authentication" and event["result"] == "success":
            if not any(peer["ip"] == event["socket"]["client"][0]
                       and peer["certificate_sha256"] == event.get("peer_certificate_sha256")
                       for peer in enrollment["allowed_peers"]):
                raise ValueError("authentication did not match an enrolled peer pin and IP")
            if event.get("tls_version") not in {"TLSv1.2", "TLSv1.3"}:
                raise ValueError("authenticated native TLS session is required")
            authentications[(event["boot_id"], event["process_ref"], event["session_id"])].append(event)
    facts, proofs, seen = [], [], set()
    for row, event in validated:
        if row["__CURSOR"] in seen:
            raise ValueError("repeated native journal cursor")
        seen.add(row["__CURSOR"])
        clock = clock_calibration(calibration, enrollment["asset_id"], event["boot_id"])
        epoch = event["occurred_epoch"]
        if not clock["valid_raw_start_epoch"] <= epoch <= clock["valid_raw_end_epoch"]:
            raise ValueError("native timestamp is outside measured clock coverage")
        proof = [execution_proof(audits, event, enrollment)]
        operation = event["operation"]
        if event["result"] == "success":
            matches = authentications.get((event["boot_id"], event["process_ref"], event["session_id"]), [])
            if (len(matches) != 1 or matches[0]["socket"] != event["socket"]
                    or not 0 <= epoch - matches[0]["occurred_epoch"] <= SESSION_SECONDS + 1):
                raise ValueError("native operation lacks its own actual authenticated worker session")
        source = "endpoint"
        remote = {}
        if operation in {"discovery_action", "fixture_read"} and event["result"] == "success":
            proof += action_proof(audits, event, enrollment)
        if operation == "remote_connection":
            remote_socket = event.get("remote_socket", {})
            if (enrollment["asset_id"] != "DMZ" or set(remote_socket) != {"client", "server"}
                    or remote_socket["client"][0] != ASSETS["DMZ"]
                    or remote_socket["server"] != [ASSETS["INTERNAL"], PORT]
                    or event["target_asset_id"] != "INTERNAL"
                    or event.get("connection_id") != connection_id(tuple(remote_socket["client"]), tuple(remote_socket["server"]))):
                raise ValueError("source connection is not the exact DMZ-to-INTERNAL data path")
            start, end = (finite_epoch(event[key]) for key in ("connect_started_epoch", "connect_completed_epoch"))
            if not 0 <= end - start <= 3.5 or abs(end - epoch) > .001:
                raise ValueError("actual native connect interval is invalid")
            connected = [item for item in matching_audit(audits, event, enrollment, "connect", start=start, end=end)
                         if sockaddr(item) == (ASSETS["INTERNAL"], PORT)]
            if len(connected) != 1:
                raise ValueError("independent successful kernel connect is required")
            proof += connected
        elif operation in {"authentication", "session_open"}:
            # External initial foothold is explicit and controlled. Only the
            # protected DMZ->INTERNAL authenticated command path is a q4 fact.
            if enrollment["asset_id"] != "INTERNAL" or event["socket"]["client"][0] != ASSETS["DMZ"]:
                operation = None
            elif event["result"] != "success":
                operation = None
            elif operation == "authentication":
                allowed = any(peer["ip"] == ASSETS["DMZ"] and peer["certificate_sha256"] == event.get("peer_certificate_sha256")
                              for peer in enrollment["allowed_peers"])
                if not allowed or event.get("tls_version") not in {"TLSv1.2", "TLSv1.3"}:
                    raise ValueError("native successful certificate pin and TLS outcome required")
                operation = "remote_authentication"
            else:
                if (event.get("auth_session_id") != event["session_id"] or event.get("connection_id") !=
                        connection_id(tuple(event["socket"]["client"]), tuple(event["socket"]["server"]))):
                    raise ValueError("target session must bind its own actual accepted tuple")
                operation = "remote_session_open"
            if operation:
                source = "auth"
                proof += [captured_accept_proof(audits, proof[0], event, enrollment, capture_context)]
        if operation in {"remote_connection", "remote_authentication", "remote_session_open"}:
            channel = event["remote_socket"] if operation == "remote_connection" else event["socket"]
            auth = event.get("auth_session_id", event["session_id"])
            if not isinstance(auth, str) or not re.fullmatch(r"[0-9a-f]{64}", auth):
                raise ValueError("actual receiver-minted authentication session is missing")
            remote = {"source_asset_id": "DMZ", "target_asset_id": "INTERNAL",
                      "connection_id": connection_id(tuple(channel["client"]), tuple(channel["server"])),
                      "auth_session_id": auth}
        proof_row = {"journal_cursor": row["__CURSOR"], "raw_journal_sha256": digest(row),
                     "raw_occurred_epoch": epoch, "raw_monotonic_ns": event["monotonic_ns"],
                     "clock_calibration_sha256": clock["sha256"],
                     "clock_offset_s": clock["offset_s"], "clock_uncertainty_s": clock["uncertainty_s"],
                     "audit_ids": [item["id"] for item in proof],
                     "audit_entry_epochs": [item["epoch"] for item in proof],
                     "audit_entry_stamp_semantics": "kernel_coarse_realtime_at_syscall_entry",
                     "audit_entry_uncertainty_s": AUDIT_ENTRY_UNCERTAINTY_S,
                     "audit_raw_sha256": digest([item["records"] for item in proof]),
                     "operation": event["operation"], "process_ref": event["process_ref"],
                     "socket": event["socket"]}
        accepts = [item for item in proof if item["syscall"] in {"accept", "accept4"}]
        if accepts:
            accepted = accepts[0]
            proof_row["accepted_socket_proof"] = {
                "claim": "successful_return_record_in_independent_root_capture_slice",
                "raw_entry_epoch": accepted["epoch"], "audit_serial": accepted["serial"],
                "parent_pid": accepted["pid"], "returned_fd": accepted["exit"],
                "capture_absolute_byte_start": capture_context["audit_start_offset"] + accepted["capture_byte_start"],
                "capture_absolute_byte_end": capture_context["audit_start_offset"] + accepted["capture_byte_end"],
                "before_child_exec_serial": proof[0]["serial"],
                "before_child_exec_capture_byte_start": capture_context["audit_start_offset"] + proof[0]["capture_byte_start"]}
        if operation in {"fixture_read", "response_queued"}:
            proof_row.update({"native_gate_supported": False, "remote_delivery_proven": False})
        if include_collection and operation == "fixture_read" and event["result"] == "success":
            operation = "collection_action"
            proof_row.update({"native_gate_supported": True,
                              "claim_kind": "collection_only_no_remote_completion"})
        if operation in {"execution_context", "discovery_action", "remote_connection", "remote_authentication", "remote_session_open", "collection_action"}:
            identifier = "native-" + digest({"cursor": row["__CURSOR"], "boot": event["boot_id"], "asset": enrollment["asset_id"]})
            fact = {"schema_version": 1, "event_id": identifier,
                    "sensor_id": f'{enrollment["asset_id"].lower()}-native-{source}',
                    "asset_id": enrollment["asset_id"], "source": source,
                    "occurred_epoch": epoch + clock["offset_s"],
                    "native_record_id": "journal-" + digest(row["__CURSOR"]) + "+" + proof[0]["id"],
                    "boot_id": event["boot_id"], "execution_unit": UNIT,
                    "operation": operation, "result": event["result"],
                    "session_id": event["session_id"], "process_ref": event["process_ref"], **remote}
            proof_row["event_id"] = identifier
            facts.append(fact)
        proofs.append(proof_row)
    return facts, proofs
