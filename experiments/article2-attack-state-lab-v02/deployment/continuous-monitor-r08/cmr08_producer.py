"""Linux root raw journal/audit monitor; no installation or activity on import.

This preserves source positions and faults, not full behavioural coverage. A
rotation is conservatively unsealed even when all observed byte spans survive.
Only a future reviewed completeness contract may upgrade interval coverage.
"""
from __future__ import annotations

import argparse
import base64
import ctypes as C
import ctypes.util
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
import uuid

from cmr08_contract import (BODY_KIND, CODE, CONFIG, MAX_AUDIT_BYTES, MAX_FRAMES,
    MAX_JOURNAL_BYTES, MAX_RECORD, MAX_RECORDS, PRIVATE_KEY, PUBLIC_KEY,
    SOURCE_MODULES, UNIT, OpenSSLSourceKey, canonical, protected_file, protected_metadata, sha,
    signed_frame, strict_json, validate_enrollment, validate_audit_custody)


class SourceFault(ValueError):
    pass


def process_identity(pid):
    path = Path("/proc") / str(pid)
    before = path.joinpath("stat").read_text().rsplit(")", 1)[1].split()
    exe = os.path.realpath(path / "exe")
    after = path.joinpath("stat").read_text().rsplit(")", 1)[1].split()
    if before[19] != after[19]:raise SourceFault("process_identity_reuse_race")
    return {"pid": pid, "startticks": int(before[19]), "exe": exe}


def monitor_identity(enrollment):
    if os.geteuid() != 0:raise ValueError("monitor runtime requires root")
    pins = {name: sha(protected_file(CODE / name, 131072)) for name in SOURCE_MODULES}
    if pins != enrollment["monitor_code_sha256"]:raise ValueError("root monitor source differs from enrollment")
    groups = Path("/proc/self/cgroup").read_text().splitlines()
    if not any(line.rsplit("/", 1)[-1] == UNIT for line in groups):
        raise ValueError("fixed root monitor systemd cgroup required")
    invocation = os.environ.get("INVOCATION_ID", "")
    if len(invocation) != 32 or any(char not in "0123456789abcdef" for char in invocation):
        raise ValueError("actual systemd invocation identity required")
    proc = process_identity(os.getpid())
    return {"boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "machine_id_sha256": sha(Path("/etc/machine-id").read_bytes()),
        "pid": proc["pid"], "startticks": proc["startticks"], "uid": os.geteuid(),
        "unit": UNIT, "invocation_id": invocation, "code_sha256": pins}


class JournalReader:
    """libsystemd cursor reader: exact retained anchor, never nearest fallback."""
    def __init__(self, units, boot_id):
        name = ctypes.util.find_library("systemd")
        if not name:raise SourceFault("libsystemd_unavailable")
        self.lib, self.libc = C.CDLL(name), C.CDLL(None)
        self.journal = C.c_void_p()
        prototypes = {
            "sd_journal_open": ([C.POINTER(C.c_void_p), C.c_int], C.c_int),
            "sd_journal_close": ([C.c_void_p], None),
            "sd_journal_add_match": ([C.c_void_p, C.c_void_p, C.c_size_t], C.c_int),
            "sd_journal_set_data_threshold": ([C.c_void_p, C.c_size_t], C.c_int),
            "sd_journal_seek_head": ([C.c_void_p], C.c_int),
            "sd_journal_seek_tail": ([C.c_void_p], C.c_int),
            "sd_journal_previous": ([C.c_void_p], C.c_int),
            "sd_journal_next": ([C.c_void_p], C.c_int),
            "sd_journal_process": ([C.c_void_p], C.c_int),
            "sd_journal_seek_cursor": ([C.c_void_p, C.c_char_p], C.c_int),
            "sd_journal_test_cursor": ([C.c_void_p, C.c_char_p], C.c_int),
            "sd_journal_get_cursor": ([C.c_void_p, C.POINTER(C.c_void_p)], C.c_int),
            "sd_journal_get_realtime_usec": ([C.c_void_p, C.POINTER(C.c_uint64)], C.c_int),
            "sd_journal_get_monotonic_usec": ([C.c_void_p, C.POINTER(C.c_uint64), C.c_void_p], C.c_int),
            "sd_journal_restart_data": ([C.c_void_p], None),
            "sd_journal_enumerate_data": ([C.c_void_p, C.POINTER(C.c_void_p), C.POINTER(C.c_size_t)], C.c_int),
        }
        for function, (args, result) in prototypes.items():
            method = getattr(self.lib, function);method.argtypes = args;method.restype = result
        self.libc.free.argtypes = [C.c_void_p];self.libc.free.restype = None
        self._ok(self.lib.sd_journal_open(C.byref(self.journal), 1 | 4))
        try:
            for match in ["_BOOT_ID=" + boot_id.replace("-", "")] + ["_SYSTEMD_UNIT=" + unit for unit in units]:
                raw = match.encode();self._ok(self.lib.sd_journal_add_match(self.journal, raw, len(raw)))
            self._ok(self.lib.sd_journal_set_data_threshold(self.journal, 0))
            self._ok(self.lib.sd_journal_seek_tail(self.journal))
            self.cursor = self._cursor() if self._ok(self.lib.sd_journal_previous(self.journal)) else None
            if self.cursor is None:self._ok(self.lib.sd_journal_seek_tail(self.journal))
        except Exception:
            self.close();raise

    @staticmethod
    def _ok(result):
        if result < 0:raise SourceFault("journal_library_error")
        return result

    def _cursor(self):
        pointer = C.c_void_p();self._ok(self.lib.sd_journal_get_cursor(self.journal, C.byref(pointer)))
        try:
            raw = C.string_at(pointer)
            if not 0 < len(raw) <= 4096:raise SourceFault("journal_cursor_size_cap")
            return raw.decode("ascii")
        finally:self.libc.free(pointer)

    def _record(self):
        realtime, monotonic, boot = C.c_uint64(), C.c_uint64(), (C.c_ubyte * 16)()
        self._ok(self.lib.sd_journal_get_realtime_usec(self.journal, C.byref(realtime)))
        self._ok(self.lib.sd_journal_get_monotonic_usec(self.journal, C.byref(monotonic), C.byref(boot)))
        fields, total = [], 0;self.lib.sd_journal_restart_data(self.journal)
        while True:
            pointer, size = C.c_void_p(), C.c_size_t()
            result = self._ok(self.lib.sd_journal_enumerate_data(self.journal, C.byref(pointer), C.byref(size)))
            if not result:break
            total += size.value
            if total > MAX_RECORD or len(fields) >= 256:raise SourceFault("journal_record_size_cap")
            fields.append(base64.b64encode(C.string_at(pointer, size.value)).decode("ascii"))
        return {"cursor": self._cursor(), "realtime_us": realtime.value,
                "monotonic_us": monotonic.value, "boot_id": bytes(boot).hex(), "fields_base64": fields}

    def poll(self):
        before = self.cursor;records, size, caught_up, after = [], 0, False, self.cursor
        self._ok(self.lib.sd_journal_process(self.journal))
        if before is not None:
            self._ok(self.lib.sd_journal_seek_cursor(self.journal, before.encode()))
            if (self._ok(self.lib.sd_journal_next(self.journal)) != 1
                    or self._ok(self.lib.sd_journal_test_cursor(self.journal, before.encode())) != 1):
                raise SourceFault("journal_exact_cursor_not_retained")
        else:
            # An empty selected stream has no retained entry to seek from.
            # A tail sentinel remains after newly arriving entries; start at
            # the selected head until the first actually emitted cursor exists.
            self._ok(self.lib.sd_journal_seek_head(self.journal))
        for _ in range(MAX_RECORDS):
            if self._ok(self.lib.sd_journal_next(self.journal)) == 0:
                caught_up = True;break
            record = self._record();record_size = len(canonical(record))
            if record_size > MAX_JOURNAL_BYTES:raise SourceFault("journal_record_wire_size_cap")
            if size + record_size > MAX_JOURNAL_BYTES:break  # Re-seek last emitted cursor next poll.
            records.append(record);size += record_size;after = record["cursor"]
        # Commit only the successfully returned batch. A later failed record
        # cannot make a signed terminal frame jump past unreturned records.
        self.cursor = after
        return {"cursor_before": before, "cursor_after": after, "records": records,
                "caught_up": caught_up, "faults": [] if before is not None else ["journal_initial_anchor_missing"]}

    def close(self):
        if self.journal:self.lib.sd_journal_close(self.journal);self.journal = C.c_void_p()


class AuditTail:
    """Keep old descriptors across observed rotation; never assert sealed handoff."""
    def __init__(self, path=None, *, source=None):
        self.path, self.retired, self.source = None if path is None else Path(path), [], source
        self.fd = None
        try:self.fd = source.open_current() if source is not None else os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        except Exception:
            if source is not None:source.close();self.source = None
            raise
        info = os.fstat(self.fd)
        if not stat.S_ISREG(info.st_mode):self.close();raise SourceFault("audit_not_regular")
        self.offset = info.st_size

    @staticmethod
    def _position(fd, offset):
        info = os.fstat(fd)
        return {"device": info.st_dev, "inode": info.st_ino, "offset": offset}

    def poll(self):
        before, spans, faults = self._position(self.fd, self.offset), [], []
        budget = MAX_AUDIT_BYTES
        def read(fd, offset, retired=False):
            nonlocal budget
            info = os.fstat(fd)
            if info.st_size < offset:raise SourceFault("audit_copytruncate_or_offset_reversal")
            count = min(info.st_size - offset, budget)
            if count:
                # pread keeps every descriptor's physical offsets independent.
                if hasattr(os, "pread"):raw = os.pread(fd, count, offset)
                else:os.lseek(fd, offset, os.SEEK_SET);raw = os.read(fd, count)
                if len(raw) != count:raise SourceFault("audit_short_or_concurrent_truncate")
                span = self._position(fd, offset)
                span.update(end_offset=offset + count, raw_base64=base64.b64encode(raw).decode("ascii"))
                spans.append(span);budget -= count
                if retired:faults.append("late_append_to_retired_audit_inode")
            return offset + count
        for old in self.retired:old[1] = read(old[0], old[1], retired=True)
        self.offset = read(self.fd, self.offset)
        current = os.fstat(self.fd)
        try:target = self.source.stat_current() if self.source is not None else self.path.stat()
        except FileNotFoundError:
            target = current;faults.append("audit_path_temporarily_missing")
        rotated = (target.st_dev, target.st_ino) != (current.st_dev, current.st_ino)
        if rotated:
            faults.append("audit_rotation_handoff_unsealed")
            if current.st_size == self.offset:
                if len(self.retired) >= 4:raise SourceFault("audit_retired_descriptor_capacity")
                new_fd = self.source.open_current() if self.source is not None else os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
                opened = os.fstat(new_fd)
                if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (target.st_dev, target.st_ino):
                    os.close(new_fd);raise SourceFault("audit_rotation_open_race")
                self.retired.append([self.fd, self.offset]);self.fd, self.offset = new_fd, 0
                self.offset = read(self.fd, self.offset)
        elif self.source is not None:self.source.bind_writer(self.fd)
        after = self._position(self.fd, self.offset)
        return {"position_before": before, "position_after": after, "spans": spans,
            "at_observed_eof": os.fstat(self.fd).st_size == self.offset,
            "rotation_observed": rotated, "faults": sorted(set(faults))}

    def close(self):
        for fd in [getattr(self, "fd", None)] + [item[0] for item in getattr(self, "retired", [])]:
            if fd is not None:os.close(fd)
        self.fd = None;self.retired = []
        if getattr(self, "source", None) is not None:self.source.close();self.source = None


def logging_tcb_snapshot(custody):
    """Compare protected local identity files and actual NSS group membership."""
    import grp
    import pwd
    validate_audit_custody(custody)
    for name, expected in custody["identity_files_sha256"].items():
        if sha(protected_file(Path(name), 1024 * 1024)) != expected:
            raise SourceFault("logging_identity_configuration_changed")
    group = grp.getgrnam("syslog")
    if group.gr_gid != 102 or [entry.gr_name for entry in grp.getgrall() if entry.gr_gid == 102] != ["syslog"]:
        raise SourceFault("logging_group_identity_changed")
    members = [{"name": user.pw_name, "uid": user.pw_uid, "primary_gid": user.pw_gid}
        for user in pwd.getpwall() if user.pw_gid == 102 or user.pw_name in group.gr_mem]
    order = lambda value: (value["uid"], value["name"], value["primary_gid"])
    if sorted(members, key=order) != sorted(custody["trusted_syslog_members"], key=order):
        raise SourceFault("logging_tcb_membership_changed")
    for uid in custody["attacked_uids"]:
        user = pwd.getpwuid(uid)
        if set(os.getgrouplist(user.pw_name, user.pw_gid)) & {0, 4, 102}:
            raise SourceFault("attacked_uid_entered_logging_or_privileged_group")
    return members


def audit_source_metadata(info, component):
    """Exact /var/log exception; generic key/code custody remains unchanged."""
    if component == "/var/log":
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 102
                or stat.S_IMODE(info.st_mode) != 0o775):
            raise SourceFault("var_log_exact_enrolled_exception_mismatch")
    elif component == "/var/log/audit":
        if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 4, 0o750):
            raise SourceFault("protected_audit_directory_mismatch")
    elif component == "audit.log":
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (0, 4, 0o640)):
            raise SourceFault("protected_active_audit_file_mismatch")
    elif not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise SourceFault("protected_audit_parent_mismatch")


class RootAuditSource:
    """Read audit via protected dirfds and an actual root auditd writer inode."""
    def __init__(self, custody):
        if os.name != "posix" or os.geteuid() != 0:raise SourceFault("linux_root_audit_opener_required")
        self.custody, self.directory_fd = validate_audit_custody(custody), None
        logging_tcb_snapshot(custody)
        descriptors = []
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            descriptors.append(os.open("/", flags));audit_source_metadata(os.fstat(descriptors[-1]), "/")
            for name, absolute in (("var", "/var"), ("log", "/var/log"), ("audit", "/var/log/audit")):
                descriptors.append(os.open(name, flags, dir_fd=descriptors[-1]))
                audit_source_metadata(os.fstat(descriptors[-1]), absolute)
            self.directory_fd = descriptors.pop()
        finally:
            for fd in reversed(descriptors):os.close(fd)

    def stat_current(self):
        logging_tcb_snapshot(self.custody)
        audit_source_metadata(os.fstat(self.directory_fd), "/var/log/audit")
        info = os.stat("audit.log", dir_fd=self.directory_fd, follow_symlinks=False)
        audit_source_metadata(info, "audit.log")
        return info

    @staticmethod
    def _daemon():
        try:
            result = subprocess.run(["/usr/sbin/auditctl", "-s"], capture_output=True, timeout=5,
                check=False, env={"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C"})
        except subprocess.SubprocessError:raise SourceFault("audit_writer_status_timeout") from None
        if result.returncode or len(result.stdout) > 65536:raise SourceFault("audit_writer_status_unavailable")
        status = dict(line.split(None, 1) for line in result.stdout.decode().splitlines() if len(line.split(None, 1)) == 2)
        if status.get("enabled") not in {"1", "2"} or not status.get("pid", "").isdigit() or int(status["pid"]) <= 0:
            raise SourceFault("audit_writer_kernel_identity_missing")
        process = process_identity(int(status["pid"]))
        user_fields = next(line.split()[1:] for line in (Path("/proc") / status["pid"] / "status").read_text().splitlines() if line.startswith("Uid:"))
        if process["exe"] != "/usr/sbin/auditd" or user_fields != ["0", "0", "0", "0"]:
            raise SourceFault("audit_writer_not_expected_root_daemon")
        return process

    def bind_writer(self, fd):
        before = self._daemon();target = os.fstat(fd);writers = []
        directory = Path("/proc") / str(before["pid"])
        entries = list((directory / "fd").iterdir())
        if len(entries) > 256:raise SourceFault("audit_writer_fd_inventory_capacity")
        for entry in entries:
            try:
                info = entry.stat()
                if (info.st_dev, info.st_ino) != (target.st_dev, target.st_ino):continue
                flags = next(line.split()[1] for line in (directory / "fdinfo" / entry.name).read_text().splitlines() if line.startswith("flags:"))
                confirmed = entry.stat()
                if (confirmed.st_dev, confirmed.st_ino) != (info.st_dev, info.st_ino):
                    raise SourceFault("audit_writer_fd_reuse_race")
                if (int(flags, 8) & os.O_ACCMODE) in (os.O_WRONLY, os.O_RDWR):writers.append(int(entry.name))
            except (FileNotFoundError, ProcessLookupError):continue
        if not writers or self._daemon() != before:raise SourceFault("audit_inode_not_bound_to_stable_actual_writer")
        self.last_binding = {"daemon": before, "writer_fd_numbers": sorted(writers),
            "device": target.st_dev, "inode": target.st_ino}
        return dict(self.last_binding)

    def open_current(self):
        expected = self.stat_current()
        fd = os.open("audit.log", os.O_RDONLY | os.O_NOFOLLOW, dir_fd=self.directory_fd)
        try:
            actual = os.fstat(fd);audit_source_metadata(actual, "audit.log")
            if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino):raise SourceFault("audit_dirfd_open_race")
            self.bind_writer(fd)
            return fd
        except Exception:os.close(fd);raise

    def close(self):
        if self.directory_fd is not None:os.close(self.directory_fd);self.directory_fd = None


def audit_health(enrollment):
    def command(args):
        try:
            value = subprocess.run(args, capture_output=True, timeout=5, check=False,
                env={"PATH": "/usr/sbin:/usr/bin:/bin", "LANG": "C"})
        except subprocess.SubprocessError:
            raise SourceFault("audit_status_query_timeout_or_error") from None
        if value.returncode or len(value.stdout) > 262144:raise SourceFault("audit_status_query_failed")
        return value.stdout
    raw = command(["/usr/sbin/auditctl", "-s"])
    status = dict(line.split(None, 1) for line in raw.decode().splitlines() if len(line.split(None, 1)) == 2)
    rules = sha(command(["/usr/sbin/auditctl", "-l"]))
    try:config = sha(protected_file(Path("/etc/audit/auditd.conf"), 65536))
    except ValueError:raise SourceFault("audit_configuration_custody_unavailable") from None
    faults = []
    for field in ("pid", "lost", "backlog", "enabled"):
        if field not in status or not status[field].isdigit():raise SourceFault("audit_status_field_missing")
    daemon = process_identity(int(status["pid"])) if int(status["pid"]) else None
    if status["enabled"] not in {"1", "2"} or daemon is None:faults.append("audit_disabled_or_daemon_missing")
    if int(status["lost"]):faults.append("audit_lost_nonzero")
    if int(status["backlog"]):faults.append("audit_backlog_nonzero")
    if rules != enrollment["audit_rules_sha256"]:faults.append("audit_rules_changed")
    if config != enrollment["audit_config_sha256"]:faults.append("audit_configuration_changed")
    return {"status": status, "daemon": daemon, "rules_sha256": rules,
            "config_sha256": config, "faults": faults}


class FrameBuilder:
    def __init__(self, enrollment_raw, identity, signer):
        self.enrollment_raw = enrollment_raw;self.enrollment = validate_enrollment(strict_json(enrollment_raw))
        self.identity, self.signer = identity, signer
        self.stream_id, self.seq, self.previous, self.faults = str(uuid.uuid4()), 0, None, set()
        self.last_capture = None

    def emit(self, journal, audit, health_before, health_after, capture):
        if self.seq >= MAX_FRAMES:raise SourceFault("frame_inventory_capacity")
        faults = set(journal["faults"] + audit["faults"])
        for snapshot in (health_before, health_after):
            if snapshot is None:faults.add("audit_health_query_unavailable")
            else:faults.update(snapshot["faults"])
        if health_before is not None and health_after is not None:
            if health_before["daemon"] != health_after["daemon"]:faults.add("audit_daemon_identity_changed")
            if health_before["rules_sha256"] != health_after["rules_sha256"]:faults.add("audit_rules_changed")
        wall = capture["end_epoch_ns"] - capture["start_epoch_ns"]
        mono = capture["end_monotonic_ns"] - capture["start_monotonic_ns"]
        if abs(wall - mono) > 50_000_000:faults.add("source_wall_monotonic_discontinuity")
        if self.last_capture is not None:
            wall_gap = capture["start_epoch_ns"] - self.last_capture["end_epoch_ns"]
            mono_gap = capture["start_monotonic_ns"] - self.last_capture["end_monotonic_ns"]
            if abs(wall_gap - mono_gap) > 50_000_000:faults.add("source_interframe_wall_monotonic_discontinuity")
        self.faults.update(faults)
        if len(self.faults) > 32:raise SourceFault("diagnostic_inventory_capacity")
        body = {"schema_version": 1, "kind": BODY_KIND, "source_id": self.enrollment["source_id"],
            "asset_id": self.enrollment["asset_id"], "enrollment_sha256": sha(self.enrollment_raw),
            "stream_id": self.stream_id, "seq": self.seq, "previous_frame_sha256": self.previous,
            "identity": self.identity, "capture": capture, "journal": journal, "audit": audit,
            "health": {"before": health_before, "after": health_after}, "faults": sorted(self.faults),
            "source_closed_watermarks": {
                "journal_cursor": journal["cursor_after"] if journal["caught_up"] and not self.faults else None,
                "audit_file_position": audit["position_after"] if audit["at_observed_eof"] and not self.faults else None,
                "source_time_complete_through": None,
                "semantics": "observed_physical_log_positions_not_complete_source_behaviour"}}
        wire = signed_frame(body, self.signer)
        self.previous, self.seq = sha(wire), self.seq + 1
        self.last_capture = dict(capture)
        return wire


def run(seconds):
    if os.name != "posix" or os.geteuid() != 0 or not 1 <= seconds <= 86400:
        raise ValueError("bounded Linux root monitor runtime required")
    enrollment_raw = protected_file(CONFIG, 65536);enrollment = validate_enrollment(strict_json(enrollment_raw))
    protected_file(PRIVATE_KEY, 8192, private=True);protected_file(PUBLIC_KEY, 4096)
    signer = OpenSSLSourceKey("/usr/bin/openssl", PUBLIC_KEY, enrollment["public_key_sha256"], private_key=PRIVATE_KEY)
    identity = monitor_identity(enrollment);builder = FrameBuilder(enrollment_raw, identity, signer)
    journal, audit = None, None
    deadline = time.monotonic() + seconds
    try:
        journal = JournalReader(enrollment["journal_units"], identity["boot_id"])
        audit = AuditTail(source=RootAuditSource(enrollment["audit_custody"]))
        while time.monotonic() < deadline:
            capture = {"start_monotonic_ns": time.monotonic_ns(), "start_epoch_ns": time.time_ns()}
            try:before = audit_health(enrollment)
            except (SourceFault, OSError):before = None
            terminal = False
            try:journal_part = journal.poll()
            except (SourceFault, OSError) as error:
                code = str(error) if isinstance(error, SourceFault) else "journal_poll_os_error"
                journal_part = {"cursor_before": journal.cursor, "cursor_after": journal.cursor, "records": [],
                    "caught_up": False, "faults": [code]};terminal = True
            audit_checkpoint = audit._position(audit.fd, audit.offset)
            try:audit_part = audit.poll()
            except (SourceFault, OSError) as error:
                code = str(error) if isinstance(error, SourceFault) else "audit_poll_os_error"
                audit_part = {"position_before": audit_checkpoint, "position_after": audit_checkpoint, "spans": [],
                    "at_observed_eof": False, "rotation_observed": False, "faults": [code]};terminal = True
            try:after = audit_health(enrollment)
            except (SourceFault, OSError):after = None
            capture.update(end_monotonic_ns=time.monotonic_ns(), end_epoch_ns=time.time_ns())
            sys.stdout.buffer.write(builder.emit(journal_part, audit_part, before, after, capture));sys.stdout.buffer.flush()
            if terminal:raise SourceFault("signed_terminal_source_fault_preserved")
            remaining = min(deadline - time.monotonic(), 1.)
            if remaining > 0:time.sleep(remaining)
    finally:
        if journal is not None:journal.close()
        if audit is not None:audit.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__);parser.add_argument("--seconds", type=int, required=True)
    args = parser.parse_args()
    try:run(args.seconds)
    except Exception as error:
        print("monitor stopped: " + type(error).__name__, file=sys.stderr);raise SystemExit(1)
