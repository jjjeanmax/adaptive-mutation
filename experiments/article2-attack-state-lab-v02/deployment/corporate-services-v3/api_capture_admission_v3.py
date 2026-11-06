"""Offline V3 API source custody, clock admission and causal first receipts.

The API JSONL source is its own family, never native Journal/audit evidence.
An externally pinned collector inventory and enrollment are prerequisites;
hashes alone do not attest a root-compromised server or collector. The fixed
reader checks the actual server PID, append FD, files and unit under the
existing nonattacked root/SSH TCB. Nothing here installs or starts a service.

Only actual server sessions produce scoped activity. Sessionless observations
stay in the verified inventory. Client instrumentation, intent, campaign and
benign-role declarations are deliberately absent from runtime admission.
"""
from __future__ import annotations

import base64
import hashlib
import inspect
import json
import math
from pathlib import Path
import re
import sys
import uuid

HERE = Path(__file__).resolve().parent
KIND = "api_proof_complete_event_v3"
ENROLLMENT_KIND = "protected_api_capture_admission_enrollment_v3"
CAPTURE_KIND = "root_readonly_api_v3_complete_prefix"
RECEIPT_KIND = "first_complete_api_v3_root_acquisition"
_AUTHORITY = object()
_SHA = re.compile(r"[0-9a-f]{64}\Z")
CORE_SHA = "3b02c3efaddd52a7a986585b796300d1044d1cd7fa11ee823a8949f802c43c93"
CLI_SHA = "b19033b07c4a571dd63db48aa3eda6c601bd60b2a65b12b9baf4b38b6b7a747b"
UNIT_SHA = "7bff256dc7b5a867e5fe587f608bf766698e339a4fcbd2d39eb6a333728c4ad6"
MAX_PREFIX = 8 * 1024 * 1024
RELEASE = "/opt/lab02-services-v3/release-v3"
UNIT = "lab02-api-v3.service"
PUBLIC_PATHS = {"registry.json": "/etc/lab02-api-v3/registry.json", "issuer.pub": "/etc/lab02-api-v3/issuer.pub"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def sha(raw):return hashlib.sha256(raw).hexdigest()


class AdmissionError(ValueError):
    def __init__(self, reason):self.reason = reason; super().__init__(reason)


def need(condition, reason):
    if not condition:raise AdmissionError(reason)


def epoch(value):
    need(type(value) in (int, float) and math.isfinite(value) and value >= 0, "invalid_reference_epoch")
    return float(value)


def strict(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, "duplicate_json_member"); result[key] = value
        return result
    def bad(_):raise AdmissionError("nonfinite_json")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def closed(value, fields):need(isinstance(value, dict) and set(value) == set(fields), "closed_api_v3_schema_required")


def _uuid(value):
    try:need(isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).int > 0, "canonical_uuid_required")
    except (AttributeError, ValueError):raise AdmissionError("canonical_uuid_required") from None


def _core():
    need(sha((HERE / "request_response_correlation_v3.py").read_bytes()) == CORE_SHA and
         sha((HERE / "corporate_api_v3.py").read_bytes()) == CLI_SHA and
         sha((HERE / UNIT).read_bytes()) == UNIT_SHA, "api_v3_reviewed_source_changed")
    if str(HERE) not in sys.path:sys.path.insert(0, str(HERE))
    import request_response_correlation_v3 as core
    need(Path(core.__file__).resolve() == HERE / "request_response_correlation_v3.py", "api_v3_import_shadowed")
    core.load_legacy()
    return core


def _remote_read_prefix(query):
    """Fixed Linux root reader; reads only the separately enrolled V3 source."""
    import base64, hashlib, json, os, pwd, stat, subprocess, sys, time, uuid
    from pathlib import Path
    keys = {"case_id", "producer_id", "producer_enrollment_raw_sha256", "source_sha256", "unit_sha256"}
    if set(query) != keys or os.geteuid() != 0 or Path("/etc/hostname").read_text().strip() != "INTERNAL":
        raise ValueError("fixed INTERNAL root API reader required")
    for key in ("case_id", "producer_id"):
        if str(uuid.UUID(query[key])) != query[key]:raise ValueError("canonical source UUID required")
    digest = lambda raw:hashlib.sha256(raw).hexdigest()
    release = Path("/opt/lab02-services-v3/release-v3"); unit_name = "lab02-api-v3.service"
    fixed = {"correlation_v3":"3b02c3efaddd52a7a986585b796300d1044d1cd7fa11ee823a8949f802c43c93",
             "entrypoint_v3":"b19033b07c4a571dd63db48aa3eda6c601bd60b2a65b12b9baf4b38b6b7a747b",
             "frozen_api_v2":{"base":"f197c2dd5fed016d59e913ff447e1076738be0d23abeb331b759dbbdb7f71cca",
                              "wrapper":"844737a1d38255915dfc436a8ae8a4bb48d5f4cfeddfd120e0c55f7a46e7d14e",
                              "contract":"f488585fff83aafe53d2a38476d6dbd44a8a201b8a8f001b5324a1e1bd4428f8",
                              "authz":"d75641a11c68638d515e22b8cf021c61b4fb6dae7ad1507eed8fb9284c9f989a"}}
    if query["source_sha256"] != fixed or query["unit_sha256"] != "7bff256dc7b5a867e5fe587f608bf766698e339a4fcbd2d39eb6a333728c4ad6":
        raise ValueError("separately reviewed V3 pins required")
    account = pwd.getpwnam("lab02api"); uid, gid = account.pw_uid, account.pw_gid
    if (uid, gid) != (999, 987):raise ValueError("reviewed API TCB account changed")
    custody = {}
    def secure(path, owner, mode, maximum):
        path = Path(path)
        if path.is_symlink() or path.resolve(strict=True) != path:raise ValueError("canonical protected path required")
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != owner or stat.S_IMODE(info.st_mode) != mode or info.st_size > maximum:
            raise ValueError("source file custody refused")
        for parent in path.parents:
            st = parent.lstat()
            if parent.is_symlink() or not stat.S_ISDIR(st.st_mode) or st.st_uid not in {0, owner} or st.st_mode & 0o022:
                raise ValueError("source ancestor custody refused")
        return info
    def read(name, path, owner, mode, maximum):
        before = secure(path, owner, mode, maximum); fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            opened = os.fstat(fd)
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):raise ValueError("inode changed on open")
            raw = b""
            while True:
                part = os.read(fd, min(65536, maximum + 1 - len(raw)))
                if not part:break
                raw += part
                if len(raw) > maximum:raise ValueError("source byte bound exceeded")
            after = os.fstat(fd)
            if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("protected file changed during read")
            custody[name] = {"path":str(path), "uid":opened.st_uid, "gid":opened.st_gid, "mode":stat.S_IMODE(opened.st_mode),
                "device":opened.st_dev, "inode":opened.st_ino, "nlink":opened.st_nlink, "bytes":len(raw), "sha256":digest(raw)}
            return raw
        finally:os.close(fd)
    code = {"correlation_v3":release/"request_response_correlation_v3.py", "entrypoint_v3":release/"corporate_api_v3.py"}
    for label, filename in {"base":"corporate_api_base.py", "wrapper":"corporate_api_v2.py", "contract":"api_contract.py", "authz":"authz_context.py"}.items():
        code["legacy_"+label] = release/"legacy-v2"/filename
    expected = {**{key:fixed[key] for key in ("correlation_v3", "entrypoint_v3")}, **{"legacy_"+k:v for k,v in fixed["frozen_api_v2"].items()}}
    for name, path in code.items():
        if digest(read(name, path, 0, 0o644, 131072)) != expected[name]:raise ValueError("producer source drift")
    if digest(read("unit", Path("/etc/systemd/system")/unit_name, 0, 0o644, 16384)) != query["unit_sha256"]:raise ValueError("unit drift")
    sys.path.insert(0, str(release)); import request_response_correlation_v3 as correlation
    folder = Path("/var/lib/lab02-api-v3")/query["case_id"]/query["producer_id"]
    metadata_raw = read("producer-v3.json", folder/"producer-v3.json", uid, 0o600, 32768)
    if digest(metadata_raw) != query["producer_enrollment_raw_sha256"]:raise ValueError("actual metadata not independently enrolled")
    metadata = json.loads(metadata_raw); correlation.validate_enrollment(metadata); old = metadata["legacy_metadata_v2"]
    if old["case_id"] != query["case_id"] or old["producer_id"] != query["producer_id"]:raise ValueError("wrong enrolled producer")
    def unit():
        result = subprocess.run(["/usr/bin/systemctl", "show", unit_name, "--no-pager", "--property=MainPID,InvocationID,ActiveState,SubState,User"], capture_output=True, timeout=5)
        if result.returncode or len(result.stdout) > 8192:raise ValueError("source unit unavailable")
        return dict(line.split("=", 1) for line in result.stdout.decode().splitlines() if "=" in line)
    before_unit = unit(); proc = Path("/proc")/str(old["pid"])
    if before_unit.get("MainPID") != str(old["pid"]) or before_unit.get("ActiveState") != "active" or before_unit.get("SubState") != "running" or before_unit.get("User") != "lab02api":
        raise ValueError("actual active API PID required")
    argv = [part for part in (proc/"cmdline").read_bytes().split(b"\0") if part]
    required = {"--case-id":query["case_id"], "--registry":"/etc/lab02-api-v3/registry.json", "--public-key":"/etc/lab02-api-v3/issuer.pub",
                "--registry-issuer":old["issuer_id"], "--public-key-sha256":old["public_key_sha256"]}
    if argv[:2] != [b"/usr/bin/python3", str(release/"corporate_api_v3.py").encode()] or len(argv) != 2 + 2*len(required):raise ValueError("actual API argv differs")
    parsed = dict(zip([value.decode() for value in argv[2::2]], [value.decode() for value in argv[3::2]]))
    if parsed != required:raise ValueError("actual API authority arguments differ")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip(); ticks = int((proc/"stat").read_text().rsplit(")", 1)[1].split()[19])
    if old["boot_id"] != boot or proc.stat().st_uid != uid or (proc/"exe").resolve() != Path("/usr/bin/python3").resolve() or (proc/"cwd").resolve() != release or (proc/"root").resolve() != Path("/") or (proc/"ns/net").stat().st_ino != Path("/proc/1/ns/net").stat().st_ino:
        raise ValueError("actual source boot/process/namespace differs")
    if "/system.slice/"+unit_name not in (proc/"cgroup").read_text():raise ValueError("actual source cgroup differs")
    registry = read("registry.json", Path("/etc/lab02-api-v3/registry.json"), 0, 0o640, 65536)
    public = read("issuer.pub", Path("/etc/lab02-api-v3/issuer.pub"), 0, 0o640, 16384)
    if digest(public) != old["public_key_sha256"]:raise ValueError("actual public issuer differs")
    path = folder/"requests-v3.jsonl"; before = secure(path, uid, 0o600, 8388608); fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    def writer_fd():
        matches = []
        for candidate in (proc/"fd").iterdir():
            try:
                st = candidate.stat()
                info = dict(line.split(":", 1) for line in (proc/"fdinfo"/candidate.name).read_text().splitlines() if ":" in line)
                flags = int(info["flags"].strip(), 8)
                if (st.st_dev, st.st_ino) == (before.st_dev, before.st_ino) and flags & os.O_APPEND and flags & os.O_ACCMODE == os.O_WRONLY:
                    matches.append({"fd":int(candidate.name), "flags":flags})
            except FileNotFoundError:continue
        if len(matches) != 1:raise ValueError("unique actual producer append FD required")
        return matches[0]
    try:
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):raise ValueError("journal inode changed")
        writer = writer_fd(); started = time.time_ns(); raw = os.pread(fd, opened.st_size, 0); ended = time.time_ns()
        if len(raw) != opened.st_size:raise ValueError("journal source read truncated")
        end = raw.rfind(b"\n")+1; complete, tail = raw[:end], raw[end:]
        if len(tail) >= 65536 or any(len(line)+1 > 65536 for line in complete.splitlines()):raise ValueError("V3 row capacity exceeded")
        after = os.fstat(fd)
        if after.st_size < opened.st_size or (after.st_dev, after.st_ino, after.st_uid, stat.S_IMODE(after.st_mode), after.st_nlink) != (opened.st_dev, opened.st_ino, uid, 0o600, 1):raise ValueError("journal custody changed")
        final_path = secure(path, uid, 0o600, 8388608)
        if (final_path.st_dev, final_path.st_ino) != (opened.st_dev, opened.st_ino):raise ValueError("journal path was replaced during acquisition")
        if writer_fd() != writer:raise ValueError("actual producer append FD changed")
        binding = {"pid":old["pid"], "startticks":ticks, "boot_id":boot, "uid":uid, "gid":gid, "invocation_id":before_unit["InvocationID"],
                   "journal_device":opened.st_dev, "journal_inode":opened.st_ino, "journal_uid":uid, "journal_gid":opened.st_gid, "journal_mode":0o600,
                   "writer_fd":writer["fd"], "writer_flags":writer["flags"]}
    finally:os.close(fd)
    if unit() != before_unit or int((proc/"stat").read_text().rsplit(")", 1)[1].split()[19]) != ticks or [part for part in (proc/"cmdline").read_bytes().split(b"\0") if part] != argv or (proc/"exe").resolve() != Path("/usr/bin/python3").resolve() or (proc/"cwd").resolve() != release:
        raise ValueError("source process changed")
    first_custody = dict(custody)
    for name, path in code.items():
        if digest(read(name, path, 0, 0o644, 131072)) != expected[name]:raise ValueError("source code changed")
    if metadata_raw != read("producer-v3.json", folder/"producer-v3.json", uid, 0o600, 32768) or registry != read("registry.json", Path("/etc/lab02-api-v3/registry.json"), 0, 0o640, 65536) or public != read("issuer.pub", Path("/etc/lab02-api-v3/issuer.pub"), 0, 0o640, 16384):
        raise ValueError("source context changed")
    if digest(read("unit", Path("/etc/systemd/system")/unit_name, 0, 0o644, 16384)) != query["unit_sha256"] or custody != first_custody:raise ValueError("source unit or protected inode changed")
    return {"schema_version":3, "kind":"root_readonly_api_v3_complete_prefix", "asset_id":"INTERNAL", "binding":binding,
            "files_base64":{name:base64.b64encode(value).decode("ascii") for name,value in {"producer-v3.json":metadata_raw, "registry.json":registry, "issuer.pub":public, "requests-v3.jsonl":complete}.items()},
            "custody":custody, "source_read_before_epoch_ns":started, "source_read_after_epoch_ns":ended,
            "journal_observed_bytes":opened.st_size, "journal_size_after":after.st_size, "retained_incomplete_tail_bytes":len(tail),
            "complete_prefix_bytes":len(complete)}


def reader_source():
    return (inspect.getsource(_remote_read_prefix) + "\nimport json,sys\nprint(json.dumps(_remote_read_prefix(json.load(sys.stdin)),sort_keys=True,separators=(',',':')))\n").encode()


def collect_root_prefix_v3(enrollment, metadata, connections, output_directory):
    """Explicit acquisition only: pinned SSH roots, then durable bytes/receipt.

    No caller-supplied receipt or success flag is accepted. Each route hop's
    live server key is checked. The caller still owns SSH routing and protects
    this collector/reference clock; this is TCB custody, not remote attestation.
    The function never runs on import and is not used by offline tests/live VM.
    An incomplete/failed acquisition is retained and is never source-admitted.
    """
    import os
    import shlex
    import time
    need(type(enrollment) is APIAdmissionEnrollmentV3, "protected_api_enrollment_required")
    config = enrollment.authorized_record()["profile"]["api_capture_admission_v3"]
    transport = config["transport"]
    need(isinstance(connections, (list, tuple)) and len(connections) == len(transport["route"]), "actual_pinned_ssh_route_required")
    for expected_name, item in zip(transport["route"], connections):
        need(isinstance(item, tuple) and len(item) == 2 and item[0] == expected_name, "actual_pinned_ssh_route_required")
        active = item[1].get_transport()
        need(active is not None and active.is_active() and active.is_authenticated(), "authenticated_operator_ssh_transport_required")
        actual_pin = "SHA256:"+base64.b64encode(hashlib.sha256(active.get_remote_server_key().asbytes()).digest()).decode().rstrip("=")
        need(actual_pin == transport["host_key_fingerprints"][expected_name], "operator_ssh_host_key_mismatch")
    folder = Path(output_directory).resolve(strict=True)
    need(folder.is_dir() and not folder.is_symlink() and not any(folder.iterdir()), "new_empty_protected_acquisition_directory_required")
    query = reader_request(metadata, enrollment)
    script = "import base64;exec(compile(base64.b64decode("+repr(base64.b64encode(reader_source()).decode())+"),'<enrolled-api-v3-root-reader>','exec'))"
    before, monotonic_before = time.time(), time.perf_counter_ns()
    stdin, stdout, stderr = connections[-1][1].exec_command("/usr/bin/python3 -c "+shlex.quote(script), timeout=30)
    # SSHClient's default text-mode readline decodes bytes. Acquire a binary
    # channel file before any read so even malformed original bytes survive.
    need(callable(getattr(stdout.channel, "makefile", None)), "binary_root_stdout_channel_required")
    stdout = stdout.channel.makefile("rb")
    stdin.write(canonical(query).decode()); stdin.flush(); stdin.channel.shutdown_write()
    raw = stdout.readline(12*1024*1024+1)
    received, monotonic_received = time.time(), time.perf_counter_ns()
    def write(name, value):
        with (folder/name).open("xb") as stream:stream.write(value); stream.flush(); os.fsync(stream.fileno())
    def sync_directory():
        if os.name == "posix":
            descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
            try:os.fsync(descriptor)
            finally:os.close(descriptor)
    # The first received raw line and its actual receipt survive later channel
    # timeout/error. A missing/failed outcome never returns a valid acquisition.
    write("capture.json", raw)
    receipt = {"schema_version":3, "kind":RECEIPT_KIND, "reference_clock_id":config["reference_clock_id"], "asset_id":"INTERNAL", "boot_id":config["source_boot_id"],
               "sha256":sha(raw), "bytes":len(raw), "reference_before_epoch":before, "reference_received_epoch":received, "qpc_duration_ns":monotonic_received-monotonic_before}
    write("receipt.json", canonical(receipt)+b"\n")
    sync_directory()
    remainder = stdout.read(1); errors = stderr.read(65537); status = stdout.channel.recv_exit_status()
    outcome_received, outcome_monotonic = time.time(), time.perf_counter_ns()
    outcome = {"schema_version":3, "kind":"api_v3_root_acquisition_outcome", "exit_status":status, "stderr_sha256":sha(errors), "stderr_bytes":len(errors),
               "capture_sha256":sha(raw), "receipt_sha256":sha(canonical(receipt)+b"\n"), "extra_stdout_bytes_observed":len(remainder),
               "outcome_reference_received_epoch":outcome_received, "outcome_qpc_duration_ns":outcome_monotonic-monotonic_before}
    write("acquisition-outcome.json", canonical(outcome)+b"\n")
    sync_directory()
    need(status == 0 and not errors and not remainder and 0 < len(raw) <= 12*1024*1024, "api_root_acquisition_failed_raw_suffix_retained")
    # Parsing follows durable original source and first receipt, never before.
    need(strict(raw).get("kind") == CAPTURE_KIND, "new_root_api_capture_kind_required")
    return raw, canonical(receipt)+b"\n"


_MODULE_SHA = sha(Path(__file__).read_bytes())


class _Protected:
    __slots__ = ("_encoded", "_digest", "_authority")
    def __init__(self, record, *, _token=None):
        need(_token is _AUTHORITY, "protected_api_factory_required")
        raw = canonical(record)
        object.__setattr__(self, "_encoded", raw); object.__setattr__(self, "_digest", sha(raw)); object.__setattr__(self, "_authority", _AUTHORITY)
    def __setattr__(self, name, value):raise AttributeError("protected API admission is immutable")
    def authorized_record(self):
        need(self._authority is _AUTHORITY and sha(self._encoded) == self._digest and sha(Path(__file__).read_bytes()) == _MODULE_SHA, "protected_api_admission_modified")
        _core()
        return strict(self._encoded)


class APIAdmissionEnrollmentV3(_Protected):pass
class VerifiedAPICaptureDiagnosticV3(_Protected):pass
class VerifiedAPIBatchV3(_Protected):pass
class AdmittedAPIEventV3(_Protected):pass


class DurableAPIAcquisitionSeriesV3:
    """Append raw polls and receipts before parsing; preserve every acquired poll.

    The caller must externally reserve the final inventory digest. This log is
    custody inside the enrolled collector TCB, not a signature or proof that a
    compromised collector did not perform another unrecorded acquisition.
    """
    def __init__(self, directory, enrollment):
        import os
        need(type(enrollment) is APIAdmissionEnrollmentV3, "protected_api_enrollment_required")
        self.directory = Path(directory).resolve()
        self.directory.mkdir(mode=0o700, exist_ok=False)
        self._enrolled = enrollment.authorized_record(); self._entries = []; self._closed = False; self._bytes = 0
        self._write("profile.json", canonical(self._enrolled["profile"])+b"\n")
    def _write(self, name, raw):
        import os
        with (self.directory/name).open("xb") as stream:stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    def append(self, capture_raw, receipt_raw):
        need(not self._closed and len(self._entries) < 4096, "api_acquisition_series_closed_or_capacity")
        need(isinstance(capture_raw, bytes) and isinstance(receipt_raw, bytes) and 0 < len(capture_raw) <= 12*1024*1024 and 0 < len(receipt_raw) <= 65536, "bounded_original_api_acquisition_required")
        need(self._bytes+len(capture_raw)+len(receipt_raw) <= 128*1024*1024, "api_acquisition_series_byte_capacity")
        sequence = len(self._entries)+1
        entry = {"sequence":sequence, "previous_sha256":sha(canonical(self._entries[-1])) if self._entries else None,
                 "capture":"capture-%05d.json"%sequence, "receipt":"receipt-%05d.json"%sequence,
                 "capture_sha256":sha(capture_raw), "receipt_sha256":sha(receipt_raw)}
        # Durability precedes semantic validation, including a failed reply.
        self._write(entry["capture"], capture_raw); self._write(entry["receipt"], receipt_raw)
        self._write("entry-%05d.json"%sequence, canonical(entry)+b"\n")
        self._sync_directory()
        self._entries.append(entry)
        self._bytes += len(capture_raw)+len(receipt_raw)
        return dict(entry)
    def _sync_directory(self):
        import os
        if os.name == "posix":
            descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:os.fsync(descriptor)
            finally:os.close(descriptor)
    def finalize(self):
        need(not self._closed and self._entries, "nonempty_open_api_acquisition_series_required")
        self._closed = True
        manifest = {"schema_version":3, "kind":"durable_root_api_v3_acquisition_series", "profile_sha256":self._enrolled["profile_sha256"], "entries":self._entries}
        self._write("acquisition-series.json", canonical(manifest)+b"\n")
        self._sync_directory()
        return manifest


def verify_enrollment(profile, *, expected_profile_sha256):
    need(isinstance(expected_profile_sha256, str) and _SHA.fullmatch(expected_profile_sha256) and sha(canonical(profile)) == expected_profile_sha256, "protected_profile_pin_mismatch")
    config = profile.get("api_capture_admission_v3") if isinstance(profile, dict) else None
    closed(config, {"schema_version", "kind", "run_id", "reference_clock_id", "run_origin_epoch", "observer_epoch_id", "source_boot_id",
                    "producer_enrollment_raw_sha256", "provider_module_sha256", "reader_source_sha256", "source_sha256", "unit_sha256", "issuer_id", "public_key_sha256",
                    "transport", "max_total_events", "max_total_bytes"})
    need(type(config["schema_version"]) is int and config["schema_version"] == 3 and config["kind"] == ENROLLMENT_KIND, "new_api_v3_enrollment_required")
    for key in ("run_id", "reference_clock_id", "issuer_id"):
        need(isinstance(config[key], str) and 0 < len(config[key]) <= 256 and all(ord(c) >= 32 for c in config[key]), "explicit_run_clock_authority_required")
    _uuid(config["observer_epoch_id"]); _uuid(config["source_boot_id"]); epoch(config["run_origin_epoch"])
    for key in ("producer_enrollment_raw_sha256", "public_key_sha256"):
        need(isinstance(config[key], str) and _SHA.fullmatch(config[key]), "independently_enrolled_source_pin_required")
    need(config["provider_module_sha256"] == _MODULE_SHA and config["reader_source_sha256"] == sha(reader_source()) and config["source_sha256"] == _core().source_pins() and config["unit_sha256"] == UNIT_SHA, "new_api_v3_code_enrollment_differs")
    transport = config["transport"]; closed(transport, {"route", "host_key_fingerprints"})
    need(transport["route"] in (["INTERNAL"], ["SOC", "INTERNAL"]) and isinstance(transport["host_key_fingerprints"], dict) and set(transport["host_key_fingerprints"]) == set(transport["route"]) and all(isinstance(pin, str) and re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", pin) for pin in transport["host_key_fingerprints"].values()), "protected_root_ssh_route_required")
    for key, limit in (("max_total_events", 100000), ("max_total_bytes", 128*1024*1024)):
        need(type(config[key]) is int and 0 < config[key] <= limit, "invalid_api_admission_capacity")
    return APIAdmissionEnrollmentV3({"profile":profile, "profile_sha256":expected_profile_sha256}, _token=_AUTHORITY)


def reader_request(metadata, enrollment):
    need(type(enrollment) is APIAdmissionEnrollmentV3, "protected_api_enrollment_required")
    config = enrollment.authorized_record()["profile"]["api_capture_admission_v3"]
    _core().validate_enrollment(metadata); old = metadata["legacy_metadata_v2"]
    need(sha(_core().canonical(metadata)+b"\n") == config["producer_enrollment_raw_sha256"], "actual_producer_not_enrolled")
    return {"case_id":old["case_id"], "producer_id":old["producer_id"], "producer_enrollment_raw_sha256":config["producer_enrollment_raw_sha256"], "source_sha256":config["source_sha256"], "unit_sha256":config["unit_sha256"]}


def _acquired(receipt, config, raw, kind):
    closed(receipt, {"schema_version", "kind", "reference_clock_id", "asset_id", "boot_id", "sha256", "bytes", "reference_before_epoch", "reference_received_epoch", "qpc_duration_ns"})
    need(type(receipt["schema_version"]) is int and receipt["schema_version"] == 3 and receipt["kind"] == kind and receipt["reference_clock_id"] == config["reference_clock_id"] and receipt["asset_id"] == "INTERNAL" and receipt["boot_id"] == config["source_boot_id"] and receipt["sha256"] == sha(raw) and type(receipt["bytes"]) is int and receipt["bytes"] == len(raw), "actual_api_first_receipt_mismatch")
    before, received = epoch(receipt["reference_before_epoch"]), epoch(receipt["reference_received_epoch"])
    duration = receipt["qpc_duration_ns"]
    need(type(duration) is int and duration >= 0 and before <= received and abs(received-before-duration/1e9) <= .05, "api_acquisition_clock_discontinuity")
    return received


def _clock(clock_raw, receipt_raw, config):
    clock = strict(clock_raw)
    closed(clock, {"schema_version", "asset_id", "boot_id", "method", "samples", "valid_raw_start_epoch", "valid_raw_end_epoch"})
    need(type(clock["schema_version"]) is int and clock["schema_version"] == 1 and clock["asset_id"] == "INTERNAL" and clock["boot_id"] == config["source_boot_id"] and clock["method"] == "reference-bracketed-native-clock", "independent_physical_server_clock_required")
    samples = clock["samples"]; need(isinstance(samples, list) and 2 <= len(samples) <= 32, "bounded_bracketing_clock_samples_required")
    lower, upper, points, received = [], [], [], _acquired(strict(receipt_raw), config, clock_raw, "independent_api_v3_clock_acquisition")
    for sample in samples:
        closed(sample, {"reference_before_epoch", "native_epoch", "reference_after_epoch"})
        before, raw, after = [epoch(sample[key]) for key in ("reference_before_epoch", "native_epoch", "reference_after_epoch")]
        need(0 <= after-before <= .25 and after <= received, "future_or_uncertain_clock_sample")
        lower.append(before-raw); upper.append(after-raw); points.append(raw)
    lo, hi = max(lower), min(upper); start, end = epoch(clock["valid_raw_start_epoch"]), epoch(clock["valid_raw_end_epoch"])
    need(lo <= hi and min(points) <= start <= end <= max(points) and end-start <= 300, "unbracketed_or_discontinuous_server_clock")
    return {"offset_s":(lo+hi)/2, "uncertainty_s":(hi-lo)/2, "start":start, "end":end, "available_epoch":received}


def _custody(custody, files, old, config):
    code = {"correlation_v3":(RELEASE+"/request_response_correlation_v3.py", CORE_SHA), "entrypoint_v3":(RELEASE+"/corporate_api_v3.py", CLI_SHA), "unit":("/etc/systemd/system/"+UNIT, UNIT_SHA)}
    for key, filename in {"base":"corporate_api_base.py", "wrapper":"corporate_api_v2.py", "contract":"api_contract.py", "authz":"authz_context.py"}.items():
        code["legacy_"+key] = (RELEASE+"/legacy-v2/"+filename, config["source_sha256"]["frozen_api_v2"][key])
    folder = "/var/lib/lab02-api-v3/"+old["case_id"]+"/"+old["producer_id"]
    need(isinstance(custody, dict) and set(custody) == set(code)|{"producer-v3.json", "registry.json", "issuer.pub"}, "exact_api_source_custody_inventory_required")
    for name, item in custody.items():
        closed(item, {"path", "uid", "gid", "mode", "device", "inode", "nlink", "bytes", "sha256"})
        path, digest = code[name] if name in code else ((folder+"/producer-v3.json") if name == "producer-v3.json" else PUBLIC_PATHS[name], sha(files[name]))
        uid, mode = (999, 0o600) if name == "producer-v3.json" else (0, 0o640 if name in PUBLIC_PATHS else 0o644)
        need(item["path"] == path and type(item["uid"]) is int and item["uid"] == uid and type(item["mode"]) is int and item["mode"] == mode and type(item["nlink"]) is int and item["nlink"] == 1 and item["sha256"] == digest and all(type(item[k]) is int and item[k] >= 0 for k in ("gid", "device", "inode", "bytes")) and item["inode"] > 0, "actual_api_protected_file_custody_mismatch")
        if name in files:need(item["bytes"] == len(files[name]), "api_custody_byte_count_mismatch")


def verify_api_capture_v3(capture_raw, clock_raw, receipt_raw, clock_receipt_raw, enrollment, *, expected_input_inventory_sha256):
    """Replay one independently pinned snapshot for diagnostics, not admission.

    The four-artifact inventory and first receipts must already have been durably
    captured by the enrolled root/SSH collector. This pure verifier cannot
    authenticate the collector that supplies its externally reserved digest.
    Only the complete acquisition-series factory mints an admissible batch;
    an isolated later prefix cannot establish the earliest recorded receipt.
    """
    need(type(enrollment) is APIAdmissionEnrollmentV3, "protected_api_enrollment_required")
    enrolled = enrollment.authorized_record(); config = enrolled["profile"]["api_capture_admission_v3"]
    need(all(isinstance(raw, bytes) for raw in (capture_raw, clock_raw, receipt_raw, clock_receipt_raw)) and 0 < len(capture_raw) <= 12*1024*1024 and 0 < len(clock_raw) <= 65536 and 0 < len(receipt_raw) <= 65536 and 0 < len(clock_receipt_raw) <= 65536, "bounded_immutable_api_source_bytes_required")
    inventory = {"capture.json":sha(capture_raw), "clock.json":sha(clock_raw), "receipt.json":sha(receipt_raw), "clock-receipt.json":sha(clock_receipt_raw)}
    need(isinstance(expected_input_inventory_sha256, str) and _SHA.fullmatch(expected_input_inventory_sha256) and sha(canonical(inventory)) == expected_input_inventory_sha256, "protected_api_input_inventory_pin_mismatch")
    capture = strict(capture_raw)
    closed(capture, {"schema_version", "kind", "asset_id", "binding", "files_base64", "custody", "source_read_before_epoch_ns", "source_read_after_epoch_ns", "journal_observed_bytes", "journal_size_after", "retained_incomplete_tail_bytes", "complete_prefix_bytes"})
    need(type(capture["schema_version"]) is int and capture["schema_version"] == 3 and capture["kind"] == CAPTURE_KIND and capture["asset_id"] == "INTERNAL", "new_root_api_capture_kind_required")
    encoded = capture["files_base64"]; need(isinstance(encoded, dict) and set(encoded) == {"producer-v3.json", "requests-v3.jsonl", "registry.json", "issuer.pub"}, "exact_raw_api_capture_inventory_required")
    try:files = {key:base64.b64decode(raw, validate=True) for key, raw in encoded.items()}
    except (ValueError, TypeError):raise AdmissionError("invalid_original_api_source_bytes") from None
    need(len(files["requests-v3.jsonl"]) <= MAX_PREFIX and len(files["producer-v3.json"]) <= 32768 and len(files["registry.json"]) <= 65536 and len(files["issuer.pub"]) <= 16384, "api_source_file_capacity_exceeded")
    core = _core(); metadata = strict(files["producer-v3.json"]); core.validate_enrollment(metadata); old = metadata["legacy_metadata_v2"]
    need(sha(files["producer-v3.json"]) == config["producer_enrollment_raw_sha256"] and old["boot_id"] == config["source_boot_id"] and old["issuer_id"] == config["issuer_id"] and old["public_key_sha256"] == config["public_key_sha256"], "actual_api_source_epoch_or_authority_not_enrolled")
    _custody(capture["custody"], files, old, config)
    binding = capture["binding"]
    closed(binding, {"pid", "startticks", "boot_id", "uid", "gid", "invocation_id", "journal_device", "journal_inode", "journal_uid", "journal_gid", "journal_mode", "writer_fd", "writer_flags"})
    need(binding["pid"] == old["pid"] and binding["boot_id"] == old["boot_id"] and binding["uid"] == 999 and binding["gid"] == 987 and binding["journal_uid"] == 999 and binding["journal_gid"] == 987 and binding["journal_mode"] == 0o600 and isinstance(binding["invocation_id"], str) and re.fullmatch(r"[0-9a-f]{32}", binding["invocation_id"]) and all(type(binding[k]) is int and binding[k] >= 0 for k in ("pid", "startticks", "uid", "gid", "journal_device", "journal_inode", "journal_uid", "journal_gid", "journal_mode", "writer_fd", "writer_flags")) and binding["pid"] > 0 and binding["startticks"] > 0 and binding["journal_inode"] > 0 and binding["writer_flags"] & 0o2000 and binding["writer_flags"] & 3 == 1, "actual_api_pid_append_fd_binding_required")
    need(all(type(capture[k]) is int and capture[k] >= 0 for k in ("source_read_before_epoch_ns", "source_read_after_epoch_ns", "journal_observed_bytes", "journal_size_after", "retained_incomplete_tail_bytes", "complete_prefix_bytes")) and capture["source_read_before_epoch_ns"] > 0 and capture["source_read_before_epoch_ns"] <= capture["source_read_after_epoch_ns"] and capture["complete_prefix_bytes"] == len(files["requests-v3.jsonl"]) and capture["journal_observed_bytes"] == capture["complete_prefix_bytes"]+capture["retained_incomplete_tail_bytes"] <= capture["journal_size_after"] <= MAX_PREFIX and capture["retained_incomplete_tail_bytes"] < 65536, "api_prefix_size_or_read_order_invalid")
    raw_received = _acquired(strict(receipt_raw), config, capture_raw, RECEIPT_KIND)
    clock = _clock(clock_raw, clock_receipt_raw, config)
    # Raw root read time is checked in its physical server clock, independently
    # of any receipt-derived offset. Midpoints retain the full uncertainty.
    read_end = capture["source_read_after_epoch_ns"]/1e9
    need(clock["start"] <= capture["source_read_before_epoch_ns"]/1e9 <= read_end <= clock["end"] and read_end+clock["offset_s"]-clock["uncertainty_s"] <= raw_received, "source_read_lacks_clock_scope_or_precedes_receipt")
    legacy = core.load_legacy()
    registry = legacy.authz.verify_registry(files["registry.json"], files["issuer.pub"], expected_issuer=config["issuer_id"], expected_public_key_sha256=config["public_key_sha256"])
    projections = core.verify_api_journal_v3(files["producer-v3.json"], files["requests-v3.jsonl"], registry, producer_enrollment_raw_sha256=config["producer_enrollment_raw_sha256"])
    rows = [projection.record() for projection in projections]
    assessments = legacy.contract.admit_rows(rows, old, registry, expected_sources=core.LEGACY_PINS)
    complete = max(raw_received, clock["available_epoch"]); events = []
    for projection, (row, computed) in zip(projections, assessments):
        access = row["access"]; raw_start = epoch(access["time"]); raw_end = raw_start+epoch(access["request_time"])
        need(clock["start"] <= raw_start <= raw_end <= clock["end"] and raw_end <= read_end, "api_event_outside_actual_acquired_clock_prefix")
        occurred = raw_start+clock["offset_s"]
        need(config["run_origin_epoch"] <= occurred-clock["uncertainty_s"] and occurred+clock["uncertainty_s"] <= complete, "api_event_reference_interval_invalid")
        claim = projection.claim()
        if claim is None:continue
        fact = {"event_id":"api-event-v3-"+sha(canonical({"producer":old["producer_id"], "request":access["request_id"]})),
                "source":"http", "sensor_id":access["sensor_id"], "request_id":access["request_id"], "session_id":claim["server_session_id"],
                "occurred_epoch":occurred, "operation":"http_request", "target":legacy.contract.ASSET, "asset_id":legacy.contract.ASSET,
                "peer_ip":access["remote_addr"], "route":access["uri"], "method":access["request_method"], "status":access["status"],
                "result":"success" if access["status"] < 400 else "denied", "bytes":access["body_bytes_sent"], "latency_ms":access["request_time"]*1000,
                "authentication":row["authentication"], "source_context":computed["http"].source_context,
                "response_delivery_proved":False, "status_semantics":"computed_application_result",
                "bytes_semantics":"computed_application_body_size"}
        if "http_x_forwarded_for" in access:fact["forwarded_for"] = access["http_x_forwarded_for"]
        events.append({"fact":fact, "source_sequence":projection.sequence, "actual_claim":claim, "record_sha256":sha(projection.record_bytes),
                       "envelope_sha256":projection.envelope_sha256, "assessment":{k:v.to_dict() for k,v in computed.items()},
                       "occurred_interval_lower_epoch":occurred-clock["uncertainty_s"], "occurred_interval_upper_epoch":occurred+clock["uncertainty_s"],
                       "raw_receipt_epoch":raw_received, "proof_complete_epoch":complete,
                       "root_capture_sha256":sha(capture_raw), "raw_receipt_sha256":sha(receipt_raw),
                       "clock_sha256":sha(clock_raw), "clock_receipt_sha256":sha(clock_receipt_raw)})
    record = {"schema_version":3, "kind":"verified_root_api_v3_diagnostic_snapshot", "profile_sha256":enrolled["profile_sha256"],
              "run_id":config["run_id"], "reference_clock_id":config["reference_clock_id"], "run_origin_epoch":config["run_origin_epoch"],
              "source_epoch":{"asset_id":"INTERNAL", "boot_id":old["boot_id"], "producer_id":old["producer_id"]}, "binding":binding,
              "prefix_record_hashes":[p.envelope_sha256 for p in projections], "all_record_count":len(projections), "sessionless_record_count":len(projections)-len(events),
              "events":events, "complete_epoch":complete, "raw_receipt_epoch":raw_received, "input_inventory_sha256":expected_input_inventory_sha256,
              "capture_sha256":sha(capture_raw), "clock_sha256":sha(clock_raw), "clock_receipt_sha256":sha(clock_receipt_raw), "receipt_sha256":sha(receipt_raw)}
    return VerifiedAPICaptureDiagnosticV3(record, _token=_AUTHORITY)


def verify_api_capture_series_v3(files, clock_raw, clock_receipt_raw, enrollment, *, expected_input_inventory_sha256, additional_clock_pairs=()):
    """Recover earliest raw acquisition from the protected complete poll series.

    Clock/context completion may be later than several raw polls. Replaying the
    latest prefix alone would retime those rows; this boundary replays every
    contiguous acquisition and keeps each row's earliest raw receipt. The
    externally reserved series inventory, not a supplied 'first' flag, enrolls
    this collector epoch. Raw and proof completion remain separate.
    """
    need(type(enrollment) is APIAdmissionEnrollmentV3, "protected_api_enrollment_required")
    enrolled = enrollment.authorized_record(); config = enrolled["profile"]["api_capture_admission_v3"]
    need(isinstance(files, dict) and all(isinstance(name, str) and isinstance(raw, bytes) for name, raw in files.items()) and
         all(len(raw) <= 12*1024*1024 for raw in files.values()) and sum(map(len, files.values())) <= 128*1024*1024 and
         isinstance(clock_raw, bytes) and isinstance(clock_receipt_raw, bytes) and 0 < len(clock_raw) <= 65536 and 0 < len(clock_receipt_raw) <= 65536,
         "bounded_original_api_acquisition_series_required")
    inventory = {name:sha(raw) for name,raw in files.items()}
    need(not set(inventory)&{"clock.json", "clock-receipt.json"}, "reserved_api_source_artifact_name")
    inventory.update({"clock.json":sha(clock_raw), "clock-receipt.json":sha(clock_receipt_raw)})
    need(isinstance(additional_clock_pairs, (list, tuple)) and len(additional_clock_pairs) <= 149, "bounded_independent_api_clock_series_required")
    clock_pairs = [(clock_raw, clock_receipt_raw)]
    for ordinal, pair in enumerate(additional_clock_pairs, 1):
        need(isinstance(pair, (list, tuple)) and len(pair) == 2 and all(isinstance(raw, bytes) and 0 < len(raw) <= 65536 for raw in pair), "bounded_independent_api_clock_series_required")
        names = ("clock-extra-%04d.json"%ordinal, "clock-receipt-extra-%04d.json"%ordinal)
        need(not set(names)&set(inventory), "reserved_api_source_artifact_name")
        inventory.update({name:sha(raw) for name,raw in zip(names,pair)})
        clock_pairs.append(tuple(pair))
    need(isinstance(expected_input_inventory_sha256, str) and _SHA.fullmatch(expected_input_inventory_sha256) and sha(canonical(inventory)) == expected_input_inventory_sha256, "protected_api_input_inventory_pin_mismatch")
    need(len({sha(pair[0]) for pair in clock_pairs}) == len(clock_pairs), "repeated_api_clock_capsule")
    clocks = [(raw, receipt, _clock(raw, receipt, config)) for raw,receipt in clock_pairs]
    clocks.sort(key=lambda item:(item[2]["available_epoch"], sha(item[0])))
    need("acquisition-series.json" in files and "profile.json" in files, "protected_api_acquisition_series_missing")
    need(files["profile.json"] == canonical(enrolled["profile"])+b"\n", "api_series_profile_differs")
    manifest = strict(files["acquisition-series.json"])
    closed(manifest, {"schema_version", "kind", "profile_sha256", "entries"})
    need(type(manifest["schema_version"]) is int and manifest["schema_version"] == 3 and manifest["kind"] == "durable_root_api_v3_acquisition_series" and manifest["profile_sha256"] == enrolled["profile_sha256"] and isinstance(manifest["entries"], list) and 1 <= len(manifest["entries"]) <= 4096, "new_api_acquisition_series_enrollment_required")
    expected_names = {"acquisition-series.json", "profile.json"}
    previous_entry = None; previous_batch = None; first_events = {}; first_order = []; last_receipt = None
    for sequence, entry in enumerate(manifest["entries"], 1):
        closed(entry, {"sequence", "previous_sha256", "capture", "receipt", "capture_sha256", "receipt_sha256"})
        capture_name, receipt_name, entry_name = "capture-%05d.json"%sequence, "receipt-%05d.json"%sequence, "entry-%05d.json"%sequence
        expected_names.update((capture_name, receipt_name, entry_name))
        need(type(entry["sequence"]) is int and entry["sequence"] == sequence and entry["previous_sha256"] == (sha(canonical(previous_entry)) if previous_entry else None) and entry["capture"] == capture_name and entry["receipt"] == receipt_name and {capture_name,receipt_name,entry_name} <= set(files), "api_series_missing_or_reordered_poll")
        need(files[entry_name] == canonical(entry)+b"\n" and entry["capture_sha256"] == sha(files[capture_name]) and entry["receipt_sha256"] == sha(files[receipt_name]), "api_series_original_poll_pin_differs")
        # Selection does not authorize these bytes; the selected factory still
        # replays exact source custody, signed context and the full API chain.
        candidate = strict(files[capture_name])
        read_start, read_end = candidate["source_read_before_epoch_ns"]/1e9, candidate["source_read_after_epoch_ns"]/1e9
        raw_prefix = base64.b64decode(candidate["files_base64"]["requests-v3.jsonl"], validate=True)
        raw_starts = [epoch(strict(line)["api_record_v2"]["access"]["time"]) for line in raw_prefix.splitlines()]
        scope_start = min([read_start, *raw_starts]); selected = next((item for item in clocks if item[2]["start"] <= scope_start <= read_end <= item[2]["end"]), None)
        need(selected is not None, "api_prefix_lacks_acquired_covering_clock_capsule")
        selected_raw, selected_receipt, _ = selected
        local_inventory = {"capture.json":sha(files[capture_name]), "clock.json":sha(selected_raw), "receipt.json":sha(files[receipt_name]), "clock-receipt.json":sha(selected_receipt)}
        batch = verify_api_capture_v3(files[capture_name], selected_raw, files[receipt_name], selected_receipt, enrollment,
                                      expected_input_inventory_sha256=sha(canonical(local_inventory))).authorized_record()
        receipt = strict(files[receipt_name])
        if last_receipt is not None:
            need(epoch(receipt["reference_before_epoch"]) >= last_receipt, "api_raw_acquisition_series_clock_regression")
        last_receipt = epoch(receipt["reference_received_epoch"])
        if previous_batch is not None:
            need(batch["binding"] == previous_batch["binding"] and batch["source_epoch"] == previous_batch["source_epoch"] and
                 len(batch["prefix_record_hashes"]) >= len(previous_batch["prefix_record_hashes"]) and
                 batch["prefix_record_hashes"][:len(previous_batch["prefix_record_hashes"])] == previous_batch["prefix_record_hashes"],
                 "api_series_source_epoch_or_prefix_changed")
        for event in batch["events"]:
            event_id = event["fact"]["event_id"]
            if event_id not in first_events:first_events[event_id] = event; first_order.append(event_id)
        previous_entry, previous_batch = entry, batch
    need(set(files) == expected_names, "api_acquisition_series_inventory_differs")
    result = previous_batch
    result["kind"] = "verified_root_api_v3_prefix_batch"
    result["events"] = [first_events[event_id] for event_id in first_order]
    result["input_inventory_sha256"] = expected_input_inventory_sha256
    result["raw_acquisition_series_sha256"] = sha(files["acquisition-series.json"])
    result["raw_acquisition_count"] = len(manifest["entries"])
    return VerifiedAPIBatchV3(result, _token=_AUTHORITY)


class APIAsOfAdmissionV3:
    """Bounded deterministic offline observer; a new instance is not live restart."""
    def __init__(self, enrollment, *, mode="offline_replay"):
        need(type(enrollment) is APIAdmissionEnrollmentV3, "protected_api_enrollment_required")
        need(mode == "offline_replay", "live_api_observer_requires_durable_epoch_activation_or_full_checkpoint")
        self._enrolled = enrollment.authorized_record(); self._config = self._enrolled["profile"]["api_capture_admission_v3"]
        self.admission_stream_id = "api-admission-stream-v3-"+sha(canonical({"profile_sha256":self._enrolled["profile_sha256"], "observer_epoch_id":self._config["observer_epoch_id"], "provider_module_sha256":_MODULE_SHA}))
        self._mode, self._watermark, self._sequence = mode, self._config["run_origin_epoch"], 0
        self._prefix, self._binding, self._source_epoch = [], None, None
        self._seen, self._bytes, self._halted = {}, 0, False
    def _fatal(self, reason):self._halted = True; raise AdmissionError(reason)
    def ingest(self, batch, *, admitted_at_epoch):
        need(not self._halted, "api_admission_stream_halted")
        need(type(batch) is VerifiedAPIBatchV3, "protected_api_batch_required")
        value = batch.authorized_record(); now = epoch(admitted_at_epoch)
        if now < self._watermark:self._fatal("api_coordinator_reference_clock_regression")
        self._watermark = now
        need(value["profile_sha256"] == self._enrolled["profile_sha256"] and value["run_id"] == self._config["run_id"] and value["reference_clock_id"] == self._config["reference_clock_id"] and value["run_origin_epoch"] == self._config["run_origin_epoch"], "api_batch_run_or_enrollment_differs")
        need(now >= value["complete_epoch"], "api_proof_not_available_at_admission")
        prefix = value["prefix_record_hashes"]
        if len(prefix) < len(self._prefix) or prefix[:len(self._prefix)] != self._prefix:self._fatal("api_prefix_mutation_or_truncation")
        if self._binding is not None and (value["binding"] != self._binding or value["source_epoch"] != self._source_epoch):self._fatal("api_source_process_or_inode_changed")
        for event in value["events"]:
            prior = self._seen.get(event["fact"]["event_id"])
            if prior is not None and event["raw_receipt_epoch"] < prior.authorized_record()["raw_receipt_epoch"]:
                self._fatal("api_earlier_raw_acquisition_omitted_from_prior_admission")
        unseen = [event for event in value["events"] if event["fact"]["event_id"] not in self._seen]
        size = sum(len(canonical(event)) for event in unseen)
        if len(prefix) > self._config["max_total_events"] or self._bytes+size > self._config["max_total_bytes"]:self._fatal("api_admission_capacity_exceeded")
        output = []
        for event in unseen:
            fact, claim = event["fact"], event["actual_claim"]
            self._sequence += 1
            selector = {"namespace":"api_actual_server_session_v3", "sensor_id":claim["sensor_id"], "server_session_id":claim["server_session_id"]}
            record = {"schema_version":3, "kind":KIND, "record_type":"activity", "admission_mode":self._mode,
                "admission_stream_id":self.admission_stream_id, "admission_sequence":self._sequence, "event_id":fact["event_id"],
                "public_entity_id":"api-entity-v3-"+sha(canonical(selector)), "server_session_id":claim["server_session_id"], "target_scope_id":fact["asset_id"],
                "source_epoch":value["source_epoch"], "reference_clock_id":value["reference_clock_id"], "run_id":value["run_id"], "run_origin_epoch":value["run_origin_epoch"],
                "occurred_epoch":fact["occurred_epoch"], "occurred_interval_lower_epoch":event["occurred_interval_lower_epoch"], "occurred_interval_upper_epoch":event["occurred_interval_upper_epoch"],
                "raw_receipt_epoch":event["raw_receipt_epoch"], "proof_complete_epoch":event["proof_complete_epoch"], "admitted_at_epoch":now,
                "age_at_admission_s":now-fact["occurred_epoch"], "physical_client_agent_proved":False, "provider_module_sha256":_MODULE_SHA,
                "origin_attribution":{"status":"actual_server_session", "physical_client_agent_proved":False, "authentication_ref":claim["authentication_ref"]},
                "payload":{"api_fact":fact, "api_source_proof":{key:event[key] for key in ("source_sequence", "record_sha256", "envelope_sha256", "assessment")},
                           "server_record_correlation_projection":claim, "input_inventory_sha256":value["input_inventory_sha256"], "clock_sha256":event["clock_sha256"],
                           "clock_receipt_sha256":event["clock_receipt_sha256"], "root_capture_sha256":event["root_capture_sha256"], "raw_receipt_sha256":event["raw_receipt_sha256"]}}
            protected = AdmittedAPIEventV3(record, _token=_AUTHORITY)
            self._seen[fact["event_id"]] = protected; output.append(protected)
        self._prefix = prefix; self._binding = value["binding"]; self._source_epoch = value["source_epoch"]; self._bytes += size
        return tuple(output)
