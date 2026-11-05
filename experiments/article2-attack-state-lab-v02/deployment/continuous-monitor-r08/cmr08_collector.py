"""Durable binary chunk receipts BEFORE verification; no live actions on import.

An enrolled source key and independently pinned operator capture/code custody
are separate trust inputs. Arbitrary blocking readline is not a timed transport.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import io
import os
from pathlib import Path
import select
import stat
import sys
import time
import uuid

from cmr08_contract import (AMENDMENT_SHA256, MAX_CAPTURE_BYTES, MAX_CHUNK, MAX_FRAME,
    MAX_FRAMES, MAX_RECEIPT_EVENT_BYTES, MAX_RECEIPT_EVENTS, MAX_RECEIPT_JOURNAL_BYTES,
    OpenSSLSourceKey, StreamVerifier, canonical, sha, strict_json, validate_enrollment)

FILES = {"enrollment.json", "source.pub", "session.json", "wire.bin", "receipt-journal.jsonl"}


class JournalCapacityError(ValueError):pass


def sync_directory(path):
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:os.fsync(fd)
        finally:os.close(fd)


def write_new(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())


def file_sha(path):
    import hashlib
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for raw in iter(lambda: stream.read(65536), b""):digest.update(raw)
    return digest.hexdigest()


def new_output(path):
    path = Path(path)
    if not path.is_absolute() or path.exists() or path.is_symlink() or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("new canonical absolute capture output required")
    path.mkdir(mode=0o700);sync_directory(path.parent);return path


class DeadlineTransport:
    """Trusted implementation interface, not a caller-provided healthy flag."""
    def read_chunk(self, maximum, timeout_s):raise NotImplementedError


class MemoryTransport(DeadlineTransport):
    def __init__(self, data):
        if not isinstance(data, io.BytesIO):raise ValueError("explicit nonblocking in-memory fixture required")
        self.stream = data
    def read_chunk(self, maximum, timeout_s):return self.stream.read(maximum)


class SocketTransport(DeadlineTransport):
    """Isolated socket or an already pinned SSH channel with real timeouts."""
    def __init__(self, channel):self.channel = channel
    def read_chunk(self, maximum, timeout_s):
        self.channel.settimeout(timeout_s)
        return self.channel.recv(maximum)


class PosixPipeTransport(DeadlineTransport):
    def __init__(self, fd):
        if os.name != "posix" or not (stat.S_ISFIFO(os.fstat(fd).st_mode) or stat.S_ISSOCK(os.fstat(fd).st_mode)):
            raise ValueError("bounded POSIX pipe/socket stdin required; use a timed socket adapter on Windows")
        self.fd = fd
    def read_chunk(self, maximum, timeout_s):
        ready, _, _ = select.select([self.fd], [], [], timeout_s)
        if not ready:raise TimeoutError("transport read deadline")
        return os.read(self.fd, maximum)


def clock_sample():return {"epoch_ns": time.time_ns(), "monotonic_ns": time.perf_counter_ns()}


class DurableJournal:
    def __init__(self, path):
        self.fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        self.count, self.bytes, self.previous = 0, 0, None
    def append(self, kind, payload):
        event = {"schema_version": 2, "event_seq": self.count, "kind": kind,
            "previous_event_sha256": self.previous, "payload": payload}
        raw = canonical(event) + b"\n"
        reserve = 0 if kind == "terminal" else MAX_RECEIPT_EVENT_BYTES
        if len(raw) > MAX_RECEIPT_EVENT_BYTES or self.bytes + len(raw) + reserve > MAX_RECEIPT_JOURNAL_BYTES or self.count >= MAX_RECEIPT_EVENTS - int(kind != "terminal"):
            raise JournalCapacityError("receipt journal capacity")
        view = memoryview(raw)
        while view:
            written = os.write(self.fd, view)
            if not written:raise OSError("receipt journal short write")
            view = view[written:]
        os.fsync(self.fd)  # Complete raw receipt is durable before verification/ack.
        self.previous, self.count, self.bytes = sha(raw), self.count + 1, self.bytes + len(raw)
        return event
    def close(self):
        if self.fd is not None:os.close(self.fd);self.fd = None


def journal_prefix(path):
    """Stream the complete canonical journal prefix; never infer a torn entry."""
    previous, count, offset = None, 0, 0
    with Path(path).open("rb") as stream:
        while True:
            raw = stream.readline(MAX_RECEIPT_EVENT_BYTES + 1)
            if not raw or not raw.endswith(b"\n") or len(raw) > MAX_RECEIPT_EVENT_BYTES:return
            try:event = strict_json(raw)
            except (ValueError, UnicodeError):return
            if (not isinstance(event, dict) or set(event) != {"schema_version", "event_seq", "kind", "previous_event_sha256", "payload"}
                    or type(event["schema_version"]) is not int or event["schema_version"] != 2
                    or type(event["event_seq"]) is not int or event["event_seq"] != count
                    or event["previous_event_sha256"] != previous or canonical(event) + b"\n" != raw
                    or event["kind"] not in {"chunk_received", "frame_verdict", "terminal"}):return
            count += 1;offset += len(raw)
            if count > MAX_RECEIPT_EVENTS or offset > MAX_RECEIPT_JOURNAL_BYTES:return
            yield event, offset
            previous = sha(raw)


def seal_capture(root, *, recovered=False):
    """Seal durable artifacts; a recovered failure time is unknown, not now."""
    root = Path(root)
    if root.resolve(strict=True) != root or root.is_symlink() or {p.name for p in root.iterdir()} != FILES:
        raise ValueError("exact unsealed private capture inventory required")
    session = strict_json((root / "session.json").read_bytes())
    count, accepted, valid_bytes, received_bytes, terminal, verdicts = 0, 0, 0, 0, None, 0
    for event, end in journal_prefix(root / "receipt-journal.jsonl"):
        count += 1;valid_bytes = end;payload = event["payload"]
        if event["kind"] == "chunk_received":received_bytes = payload["wire_end"]
        elif event["kind"] == "frame_verdict":
            verdicts += 1
            if payload["accepted"]:accepted += 1
        elif event["kind"] == "terminal":terminal = payload
    wire_bytes, journal_bytes = (root / "wire.bin").stat().st_size, (root / "receipt-journal.jsonl").stat().st_size
    failure = terminal["code"] if terminal is not None and terminal["code"] != "transport_eof_no_signed_close" else None
    if terminal is None:failure = "interrupted_capture_completion_unconfirmed"
    if valid_bytes != journal_bytes:failure = "torn_or_invalid_receipt_journal_suffix"
    if received_bytes != wire_bytes:failure = "raw_bytes_without_durable_receipt"
    manifest = {"schema_version": 2, "kind": "cmr08_durable_signed_source_capture_v2",
        "monitor_protocol_sha256": AMENDMENT_SHA256, "seal_mode": "interrupted_recovery" if recovered else "normal",
        "recorded_at_utc": datetime.now(timezone.utc).isoformat(),
        "source_id": session["source_id"], "enrollment_sha256": session["enrollment_sha256"],
        "public_key_sha256": session["public_key_sha256"], "collector_source_sha256": session["collector_source_sha256"],
        "accepted_prefix_frames": accepted, "frame_verdicts": verdicts, "receipt_events": count,
        "journal_valid_prefix_bytes": valid_bytes, "journal_unparsed_suffix_bytes": journal_bytes - valid_bytes,
        "receipted_wire_bytes": received_bytes, "unreceipted_wire_suffix_bytes": wire_bytes - received_bytes,
        "failure": failure, "status": "verified_raw_prefix_received" if failure is None else "refused_or_interrupted_suffix_preserved",
        "files_sha256": {name: file_sha(root / name) for name in sorted(FILES)},
        "signed_stream_close_received": False, "continuous_interval_coverage_claimed": False,
        "ground_truth_or_state_labels_used": False, "collector_clock_custody": "external_operator_trust_required"}
    raw = canonical(manifest) + b"\n";write_new(root / "capture.json", raw)
    sync_directory(root)
    return {"manifest": str(root / "capture.json"), "manifest_sha256": sha(raw), "status": manifest["status"],
            "accepted_prefix_frames": accepted, "failure": failure}


def collect_stream(stream, output, *, enrollment_raw, enrollment_sha256, verifier, read_deadline_s=10.):
    source_pin = sha(Path(__file__).read_bytes())
    if sha(enrollment_raw) != enrollment_sha256:raise ValueError("external enrollment pin mismatch")
    enrollment = validate_enrollment(strict_json(enrollment_raw))
    if sha(verifier._public_raw) != enrollment["public_key_sha256"]:raise ValueError("source verifier differs from enrollment")
    if isinstance(stream, io.BytesIO):stream = MemoryTransport(stream)
    if not isinstance(stream, DeadlineTransport):raise ValueError("actual bounded binary transport adapter required")
    if type(read_deadline_s) not in (int, float) or not 0 < read_deadline_s <= 60:raise ValueError("bounded frame read deadline required")
    output = new_output(output)
    write_new(output / "enrollment.json", enrollment_raw);write_new(output / "source.pub", verifier._public_raw)
    write_new(output / "session.json", canonical({"schema_version": 2, "kind": "cmr08_collector_session_v2",
        "monitor_protocol_sha256": AMENDMENT_SHA256, "collector_session_id": str(uuid.uuid4()),
        "source_id": enrollment["source_id"], "enrollment_sha256": enrollment_sha256,
        "public_key_sha256": enrollment["public_key_sha256"], "collector_source_sha256": source_pin,
        "read_deadline_s": read_deadline_s, "clock_domain": "same_collector_session_perf_counter_and_wall"}) + b"\n")
    journal = DurableJournal(output / "receipt-journal.jsonl")
    wire_fd = os.open(output / "wire.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
    sync_directory(output)
    chain, pending, total, frame_start, frames = StreamVerifier(verifier, enrollment_raw), bytearray(), 0, 0, 0
    deadline = time.perf_counter() + read_deadline_s
    def terminal(code, before, after):
        journal.append("terminal", {"code": code, "clock_before": before, "clock_after": after,
            "pending_frame_start": frame_start, "wire_end": total, "partial_frame_bytes": len(pending)})
    def terminal_now(code):
        observed = clock_sample();terminal(code, observed, observed)
    try:
        while True:
            before = clock_sample()
            try:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:raise TimeoutError("whole-frame deadline")
                if total >= MAX_CAPTURE_BYTES:terminal("capture_storage_capacity", before, clock_sample());break
                raw = stream.read_chunk(min(MAX_CHUNK, MAX_CAPTURE_BYTES - total), remaining)
                after = clock_sample()
            except Exception as error:
                after = clock_sample()
                terminal("transport_read_timeout" if isinstance(error, TimeoutError) else "transport_read_failure_" + type(error).__name__, before, after);break
            if not isinstance(raw, bytes) or len(raw) > min(MAX_CHUNK, MAX_CAPTURE_BYTES - total):
                terminal("transport_binary_or_chunk_bound_violation", before, after);break
            if not raw:
                terminal("transport_eof_partial_frame" if pending else "empty_source_stream" if not frames else "transport_eof_no_signed_close", before, after);break
            view = memoryview(raw)
            while view:
                written = os.write(wire_fd, view)
                if not written:raise OSError("wire short write")
                view = view[written:]
            os.fsync(wire_fd)
            chunk = journal.append("chunk_received", {"wire_start": total, "wire_end": total + len(raw),
                "raw_sha256": sha(raw), "clock_before": before, "clock_after": after})
            total += len(raw);pending.extend(raw)
            stop = False
            while b"\n" in pending:
                length = pending.index(10) + 1
                if length > MAX_FRAME:terminal_now("frame_size_capacity");stop = True;break
                if frames >= MAX_FRAMES:terminal_now("frame_inventory_capacity");stop = True;break
                frame = bytes(pending[:length]);del pending[:length]
                try:chain.accept(frame);accepted, error_code = True, None
                except Exception as error:accepted, error_code = False, "frame_verification_" + type(error).__name__
                observed = clock_sample()
                journal.append("frame_verdict", {"frame_index": frames, "wire_start": frame_start,
                    "wire_end": frame_start + length, "wire_sha256": sha(frame),
                    "first_complete_chunk_event_seq": chunk["event_seq"], "accepted": accepted,
                    "error_code": error_code, "observed_clock": observed})
                frame_start += length;frames += 1
                if not accepted:terminal("authenticated_frame_prefix_refused", observed, observed);stop = True;break
                deadline = time.perf_counter() + read_deadline_s
            if stop:break
            if len(pending) > MAX_FRAME:terminal_now("frame_size_capacity");break
    except JournalCapacityError:
        # The reserved terminal slot remains available. Any raw bytes whose
        # chunk receipt did not commit stay explicitly unreceipted, not timed.
        observed = clock_sample()
        terminal("receipt_journal_capacity", observed, observed)
    finally:
        os.close(wire_fd);journal.close()
    if sha(Path(__file__).read_bytes()) != source_pin:raise ValueError("collector source changed; durable capture left unsealed")
    return seal_capture(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True);parser.add_argument("--enrollment", type=Path, required=True)
    parser.add_argument("--enrollment-sha256", required=True);parser.add_argument("--public-key", type=Path, required=True)
    parser.add_argument("--openssl", required=True);parser.add_argument("--read-deadline-s", type=float, default=10.)
    args = parser.parse_args()
    try:
        raw = args.enrollment.read_bytes();value = validate_enrollment(strict_json(raw))
        verifier = OpenSSLSourceKey(args.openssl, args.public_key, value["public_key_sha256"])
        result = collect_stream(PosixPipeTransport(sys.stdin.fileno()), args.output, enrollment_raw=raw,
            enrollment_sha256=args.enrollment_sha256, verifier=verifier, read_deadline_s=args.read_deadline_s)
        print(canonical(result).decode())
        if result["failure"]:raise SystemExit(1)
    except Exception as error:
        print("collector stopped: " + type(error).__name__, file=sys.stderr);raise SystemExit(1)
