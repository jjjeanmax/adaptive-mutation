"""M0: strict, source-aware normalization of lab02 r07 telemetry."""
from __future__ import annotations
from collections import Counter
from typing import Iterable

ALLOWED_SOURCES = {"http", "waf", "api", "auth", "dns", "flow", "application", "endpoint", "infrastructure"}
REQUIRED = {"source", "occurred_s", "received_s"}

class TelemetryError(ValueError):
    pass

def normalize_events(events: Iterable[dict], *, available_sources=None, max_clock_skew_s=0.0):
    """Normalize run-relative events; reject labels, secrets and duplicate records."""
    events = list(events)
    available = set(available_sources) if available_sources is not None else set(ALLOWED_SOURCES)
    if not available <= ALLOWED_SOURCES:
        raise TelemetryError("unknown source in availability declaration")
    output, seen, rejected = [], set(), Counter()
    forbidden = {"truth", "scenario", "ground_truth", "label", "q_true", "password", "token", "authorization_header", "raw_payload"}
    for index, raw in enumerate(events):
        if not isinstance(raw, dict):
            rejected["not_object"] += 1; continue
        if forbidden.intersection(raw):
            rejected["forbidden_field"] += 1; continue
        if REQUIRED - raw.keys():
            rejected["missing_required"] += 1; continue
        source = raw["source"]
        if source not in ALLOWED_SOURCES:
            rejected["unknown_source"] += 1; continue
        try:
            occurred, received = float(raw["occurred_s"]), float(raw["received_s"])
        except (TypeError, ValueError):
            rejected["invalid_time"] += 1; continue
        if occurred < 0 or received < 0 or received + 1e-9 < occurred - max_clock_skew_s:
            rejected["invalid_time_order"] += 1; continue
        event = {"event_id": str(raw.get("event_id", index)), "source": source,
                 "occurred_s": occurred, "received_s": received,
                 "event_type": str(raw.get("event_type", raw.get("type", source))),
                 "subject_id": str(raw.get("subject_id", "unknown")),
                 "session_id": str(raw.get("session_id", "unknown")),
                 "target": str(raw.get("target", "unknown")),
                 "operation": str(raw.get("operation", "unknown")),
                 "result": str(raw.get("result", "unknown")),
                 "route": str(raw.get("route", "unknown")),
                 "method": str(raw.get("method", "unknown")).upper(),
                 "status": int(raw.get("status", 0)),
                 "object_id": str(raw.get("object_id", "unknown")),
                 "role": str(raw.get("role", "unknown")),\n                 "bytes": int(raw.get("bytes", 0)),\n                 "latency_ms": float(raw.get("latency_ms", 0.0)),\n                 "parameter_count": int(raw.get("parameter_count", 0)),
                 "source_available": source in available}
        key = (event["event_id"], source, occurred, received)
        if key in seen:
            rejected["duplicate"] += 1; continue
        seen.add(key); output.append(event)
    output.sort(key=lambda e: (e["received_s"], e["occurred_s"], e["event_id"]))
    return {"events": output, "available_sources": sorted(available),
            "source_mask": {s: s in available for s in sorted(ALLOWED_SOURCES)},
            "counts": {"input": len(events), "accepted": len(output), "rejected": dict(rejected)}}
