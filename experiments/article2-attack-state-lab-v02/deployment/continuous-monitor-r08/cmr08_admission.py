"""Pinned durable-prefix replay; no healthy-idle/state-path admission."""
from __future__ import annotations
from pathlib import Path

from cmr08_contract import (AMENDMENT_SHA256, MAX_CAPTURE_BYTES, MAX_CHUNK, MAX_FRAME,
    MAX_FRAMES, MAX_RECEIPT_JOURNAL_BYTES, OpenSSLSourceKey, StreamVerifier,
    canonical, integer, sha, strict_json)
from cmr08_collector import FILES, file_sha, journal_prefix

_TOKEN = object()


def pinned_path(root, name, expected, maximum, *, empty=False):
    if not isinstance(name, str) or Path(name).name != name or name in {"", ".", ".."}:raise ValueError("fixed sibling capture file required")
    path = root / name
    if path.is_symlink() or path.resolve(strict=True) != path or not int(not empty) <= path.stat().st_size <= maximum:
        raise ValueError("bounded canonical nonlinked raw file required")
    if file_sha(path) != expected:raise ValueError("raw capture pin mismatch")
    return path


def read_pinned(root, name, expected, maximum):return pinned_path(root, name, expected, maximum).read_bytes()


def checked_clock(value):
    if not isinstance(value, dict) or set(value) != {"epoch_ns", "monotonic_ns"}:raise ValueError("exact actual clock sample required")
    for field in value:integer(value[field], field, positive=True)
    return value


def clock_faults(before, after, previous):
    checked_clock(before);checked_clock(after)
    if after["monotonic_ns"] < before["monotonic_ns"]:raise ValueError("collector monotonic reversal")
    reasons = []
    if abs((after["epoch_ns"]-before["epoch_ns"])-(after["monotonic_ns"]-before["monotonic_ns"])) > 50_000_000:
        reasons.append("collector_wall_monotonic_discontinuity")
    if previous is not None:
        if before["monotonic_ns"] < previous["monotonic_ns"]:raise ValueError("collector receipt/verdict event reversal")
        if abs((before["epoch_ns"]-previous["epoch_ns"])-(before["monotonic_ns"]-previous["monotonic_ns"])) > 50_000_000:
            reasons.append("collector_interevent_wall_monotonic_discontinuity")
    return reasons


class AdmittedRawMonitorStream:
    __slots__ = ("_snapshot", "snapshot_sha256")
    def __init__(self, snapshot, *, _token=None):
        if _token is not _TOKEN:raise ValueError("use independent pinned monitor admission")
        raw = canonical(snapshot);object.__setattr__(self, "_snapshot", raw);object.__setattr__(self, "snapshot_sha256", sha(raw))
    def __setattr__(self, *_):raise AttributeError("admitted raw stream is immutable")
    @property
    def evidence(self):return strict_json(self._snapshot)
    def at_receipt(self, collector_monotonic_cutoff_ns):
        """Original received bytes, with separately recorded verification latency.

        This is offline source replay, not a claim that computation/verification
        had already completed at the receipt anchor. Terminal/clock diagnostics
        are included only when originally observed by the requested cutoff.
        """
        integer(collector_monotonic_cutoff_ns, "collector receipt cutoff")
        evidence = self.evidence
        frames = [f for f in evidence["frames"] if f["receipt"]["collector_monotonic_read_return_ns"] <= collector_monotonic_cutoff_ns]
        events = [e for e in evidence["events"] if e["known_at_collector_monotonic_ns"] <= collector_monotonic_cutoff_ns]
        return {"frames": frames, "events": events, "coverage": "unobserved", "healthy_idle_proved": False,
            "state_path_admitted": False, "snapshot_sha256": self.snapshot_sha256,
            "asof_collector_monotonic_ns": collector_monotonic_cutoff_ns, "future_frames_or_faults_used": False,
            "live_computation_time_claimed": False,
            "reasons": sorted({r for f in frames for r in f["diagnostics"]} | {r for e in events for r in e["reasons"]}
                | {"source_behaviour_completeness_not_proved", "continuous_state_path_not_observable"})}


def admit_capture(root, manifest_sha256, *, enrollment_sha256, public_key_sha256, collector_source_sha256, openssl):
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root or root.is_symlink():raise ValueError("canonical private operator capture root required")
    manifest = strict_json(read_pinned(root, "capture.json", manifest_sha256, 65536))
    required = {"schema_version", "kind", "monitor_protocol_sha256", "seal_mode", "recorded_at_utc", "source_id",
        "enrollment_sha256", "public_key_sha256", "collector_source_sha256", "accepted_prefix_frames", "frame_verdicts",
        "receipt_events", "journal_valid_prefix_bytes", "journal_unparsed_suffix_bytes", "receipted_wire_bytes",
        "unreceipted_wire_suffix_bytes", "failure", "status", "files_sha256", "signed_stream_close_received",
        "continuous_interval_coverage_claimed", "ground_truth_or_state_labels_used", "collector_clock_custody"}
    if (not isinstance(manifest, dict) or set(manifest) != required or type(manifest["schema_version"]) is not int
            or manifest["schema_version"] != 2 or manifest["kind"] != "cmr08_durable_signed_source_capture_v2"
            or manifest["monitor_protocol_sha256"] != AMENDMENT_SHA256
            or manifest["seal_mode"] not in {"normal", "interrupted_recovery"}
            or manifest["enrollment_sha256"] != enrollment_sha256 or manifest["public_key_sha256"] != public_key_sha256
            or manifest["collector_source_sha256"] != collector_source_sha256
            or any(manifest[field] is not False for field in ("signed_stream_close_received", "continuous_interval_coverage_claimed", "ground_truth_or_state_labels_used"))):
        raise ValueError("closed amendment-bound durable raw-only capture required")
    inventory = manifest["files_sha256"]
    if not isinstance(inventory, dict) or set(inventory) != FILES or {p.name for p in root.iterdir()} != FILES | {"capture.json"}:
        raise ValueError("exact reserved capture inventory required")
    if inventory["enrollment.json"] != enrollment_sha256 or inventory["source.pub"] != public_key_sha256:raise ValueError("external pins differ")
    enrollment_raw = read_pinned(root, "enrollment.json", enrollment_sha256, 65536)
    read_pinned(root, "source.pub", public_key_sha256, 4096)
    session = strict_json(read_pinned(root, "session.json", inventory["session.json"], 16384))
    session_fields = {"schema_version", "kind", "monitor_protocol_sha256", "collector_session_id", "source_id",
        "enrollment_sha256", "public_key_sha256", "collector_source_sha256", "read_deadline_s", "clock_domain"}
    if (not isinstance(session, dict) or set(session) != session_fields or session["schema_version"] != 2
            or session["kind"] != "cmr08_collector_session_v2" or session["monitor_protocol_sha256"] != AMENDMENT_SHA256
            or session["clock_domain"] != "same_collector_session_perf_counter_and_wall"
            or any(session[key] != manifest[key] for key in ("source_id", "enrollment_sha256", "public_key_sha256", "collector_source_sha256"))):
        raise ValueError("independent collector session/custody binding mismatch")
    wire_path = pinned_path(root, "wire.bin", inventory["wire.bin"], MAX_CAPTURE_BYTES, empty=True)
    journal_path = pinned_path(root, "receipt-journal.jsonl", inventory["receipt-journal.jsonl"], MAX_RECEIPT_JOURNAL_BYTES, empty=True)
    verifier = OpenSSLSourceKey(openssl, root / "source.pub", public_key_sha256)
    chain = StreamVerifier(verifier, enrollment_raw)
    if chain.enrollment["source_id"] != session["source_id"] or chain.enrollment["public_key_sha256"] != public_key_sha256:raise ValueError("source identity mismatch")
    frames, chunks, events = [], {}, []
    previous_clock, valid_bytes, received_bytes, frame_offset, verdicts, event_count = None, 0, 0, 0, 0, 0
    rejected, terminal = False, None
    with wire_path.open("rb") as wire:
        for event, end in journal_prefix(journal_path):
            if terminal is not None:raise ValueError("terminal capture cannot reconnect")
            event_count += 1;valid_bytes = end;payload, kind = event["payload"], event["kind"]
            if kind == "chunk_received":
                fields = {"wire_start", "wire_end", "raw_sha256", "clock_before", "clock_after"}
                if not isinstance(payload, dict) or set(payload) != fields:raise ValueError("exact durable chunk receipt required")
                start, stop = payload["wire_start"], payload["wire_end"]
                integer(start, "chunk start");integer(stop, "chunk end", positive=True)
                if start != received_bytes or not 0 < stop-start <= MAX_CHUNK or stop > wire_path.stat().st_size:raise ValueError("raw chunk offset gap/size")
                wire.seek(start);raw = wire.read(stop-start)
                if sha(raw) != payload["raw_sha256"]:raise ValueError("chunk digest differs from durable bytes")
                reasons = clock_faults(payload["clock_before"], payload["clock_after"], previous_clock)
                previous_clock = payload["clock_after"];received_bytes = stop
                chunks[event["event_seq"]] = payload
            elif kind == "frame_verdict":
                fields = {"frame_index", "wire_start", "wire_end", "wire_sha256", "first_complete_chunk_event_seq", "accepted", "error_code", "observed_clock"}
                if not isinstance(payload, dict) or set(payload) != fields or payload["frame_index"] != verdicts or type(payload["accepted"]) is not bool:
                    raise ValueError("exact original verification verdict required")
                if rejected:raise ValueError("cannot promote frames after a refused prefix")
                start, stop = payload["wire_start"], payload["wire_end"]
                integer(start, "frame start");integer(stop, "frame end", positive=True)
                if start != frame_offset or not 0 < stop-start <= MAX_FRAME or stop > received_bytes:raise ValueError("frame prefix offset/size")
                chunk_seq = payload["first_complete_chunk_event_seq"]
                if chunk_seq not in chunks or not chunks[chunk_seq]["wire_start"] < stop <= chunks[chunk_seq]["wire_end"]:
                    raise ValueError("first complete receipt must be the chunk carrying the final LF")
                chunk = chunks[chunk_seq]
                wire.seek(start);raw = wire.read(stop-start)
                if not raw.endswith(b"\n") or b"\n" in raw[:-1] or sha(raw) != payload["wire_sha256"]:raise ValueError("frame bytes/boundary digest mismatch")
                observed = checked_clock(payload["observed_clock"])
                reasons = clock_faults(observed, observed, previous_clock);previous_clock = observed
                if payload["accepted"]:
                    if payload["error_code"] is not None:raise ValueError("accepted frame cannot carry a verification error")
                    body, source_reasons = chain.accept(raw)
                    receipt = {"wire_start": start, "wire_end": stop, "frame_sha256": sha(raw), "bytes": len(raw),
                        "reference_before_epoch_ns": chunk["clock_before"]["epoch_ns"],
                        "reference_first_complete_epoch_ns": chunk["clock_after"]["epoch_ns"],
                        "reference_read_return_epoch_ns": chunk["clock_after"]["epoch_ns"],
                        "collector_monotonic_before_ns": chunk["clock_before"]["monotonic_ns"],
                        "collector_monotonic_read_return_ns": chunk["clock_after"]["monotonic_ns"],
                        "complete_bounded_frame_received": True, "source_timestamp_used_as_receipt": False}
                    frames.append({"body": body, "receipt": receipt, "frame_sha256": sha(raw),
                        "verification_known_at_collector_monotonic_ns": observed["monotonic_ns"], "diagnostics": source_reasons})
                else:
                    if not isinstance(payload["error_code"], str):raise ValueError("refused frame error required")
                    reasons.append(payload["error_code"]);rejected = True
                frame_offset = stop;verdicts += 1
                if verdicts > MAX_FRAMES:raise ValueError("frame inventory capacity")
            elif kind == "terminal":
                fields = {"code", "clock_before", "clock_after", "pending_frame_start", "wire_end", "partial_frame_bytes"}
                if not isinstance(payload, dict) or set(payload) != fields:raise ValueError("exact terminal transport observation required")
                if payload["wire_end"] != received_bytes or payload["pending_frame_start"] != frame_offset or payload["partial_frame_bytes"] != received_bytes-frame_offset:
                    raise ValueError("terminal partial raw prefix mismatch")
                reasons = clock_faults(payload["clock_before"], payload["clock_after"], previous_clock)
                if payload["code"] != "transport_eof_no_signed_close":reasons.append(payload["code"])
                previous_clock = payload["clock_after"];terminal = payload
            else:raise ValueError("unknown receipt journal event")
            events.append({"kind": kind, "event_seq": event["event_seq"],
                "known_at_collector_monotonic_ns": previous_clock["monotonic_ns"], "reasons": reasons})
    sizes = {"journal_valid_prefix_bytes": valid_bytes, "journal_unparsed_suffix_bytes": journal_path.stat().st_size-valid_bytes,
        "receipted_wire_bytes": received_bytes, "unreceipted_wire_suffix_bytes": wire_path.stat().st_size-received_bytes,
        "accepted_prefix_frames": len(frames), "frame_verdicts": verdicts, "receipt_events": event_count}
    if any(manifest[key] != value for key, value in sizes.items()):raise ValueError("durable accepted/refused inventory mismatch")
    expected_failure = None if terminal is not None and terminal["code"] == "transport_eof_no_signed_close" else terminal["code"] if terminal is not None else "interrupted_capture_completion_unconfirmed"
    if sizes["journal_unparsed_suffix_bytes"]:expected_failure = "torn_or_invalid_receipt_journal_suffix"
    if sizes["unreceipted_wire_suffix_bytes"]:expected_failure = "raw_bytes_without_durable_receipt"
    expected_status = "verified_raw_prefix_received" if expected_failure is None else "refused_or_interrupted_suffix_preserved"
    if manifest["failure"] != expected_failure or manifest["status"] != expected_status:raise ValueError("failure/closure status contradicted by durable journal")
    return AdmittedRawMonitorStream({"schema_version": 2, "kind": "cmr08_admitted_durable_raw_prefix_v2",
        "monitor_protocol_sha256": AMENDMENT_SHA256, "capture_manifest_sha256": manifest_sha256,
        "collector_source_sha256": collector_source_sha256, "enrollment_sha256": enrollment_sha256,
        "public_key_sha256": public_key_sha256, "source_id": manifest["source_id"], "frames": frames, "events": events,
        "raw_prefix_only": True, "source_identity_confirmed_by_admitted_frames": bool(frames),
        "coverage": "unobserved", "healthy_idle_proved": False, "state_path_admitted": False,
        "refused_suffix_preserved": expected_failure is not None, "failure": expected_failure,
        "unprocessed_received_suffix_bytes": received_bytes-frame_offset, **sizes,
        "trust_boundary": "external_source_key_and_collector_code_capture_custody_not_root_compromise_attestation"}, _token=_TOKEN)
