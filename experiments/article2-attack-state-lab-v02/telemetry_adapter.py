"""M0: strict, source-aware normalization of lab02 r07 telemetry."""
from __future__ import annotations
from collections import Counter
import math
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
        if not isinstance(source,str) or source not in ALLOWED_SOURCES:
            rejected["unknown_source"] += 1; continue
        try:
            occurred, received = float(raw["occurred_s"]), float(raw["received_s"])
        except (TypeError, ValueError):
            rejected["invalid_time"] += 1; continue
        if not math.isfinite(occurred) or not math.isfinite(received):
            rejected["invalid_time"] += 1; continue
        if occurred < 0 or received < 0 or received + 1e-9 < occurred - max_clock_skew_s:
            rejected["invalid_time_order"] += 1; continue
        raw_context = raw.get("source_context", {})
        if raw_context is None: raw_context = {}
        if not isinstance(raw_context, dict):
            rejected["invalid_source_context"] += 1; continue
        context_keys = {"allowlisted","corporate_vpn","identity_verified","managed_device",
                        "approved_ticket_active","scope_match","window_valid","principal_type"}
        context = {k: raw_context.get(k, False if k != "principal_type" else "unknown")
                   for k in context_keys}
        if any(k != "principal_type" and not isinstance(v, bool) for k,v in context.items()):
            rejected["invalid_source_context"] += 1; continue
        context_present=raw.get("source_context_present",bool(raw_context))
        if not isinstance(context_present,bool):
            rejected["invalid_source_context"] += 1; continue
        try:
            status=int(raw.get("status",0))
            byte_count=int(raw.get("bytes",0))
            latency=float(raw.get("latency_ms",0.0))
            parameter_count=int(raw.get("parameter_count",0))
            if (status<0 or byte_count<0 or parameter_count<0 or
                    not math.isfinite(latency) or latency<0):
                raise ValueError("invalid numeric observation")
        except (TypeError,ValueError,OverflowError):
            rejected["invalid_numeric"] += 1; continue
        event = {"event_id": str(raw.get("event_id", index)), "source": source,
                 "source_context": context,
                 "source_context_present": context_present,
                 "occurred_s": occurred, "received_s": received,
                 "event_type": str(raw.get("event_type", raw.get("type", source))),
                 "subject_id": str(raw.get("subject_id", "unknown")),
                 "session_id": str(raw.get("session_id", "unknown")),
                 "target": str(raw.get("target", "unknown")),
                 "operation": str(raw.get("operation", "unknown")),
                 "result": str(raw.get("result", "unknown")),
                 "route": str(raw.get("route", "unknown")),
                 "method": str(raw.get("method", "unknown")).upper(),
                 "status": status,
                 "object_id": str(raw.get("object_id", "unknown")),
                 "role": str(raw.get("role", "unknown")),
                 "bytes": byte_count,
                 "latency_ms": latency,
                 "parameter_count": parameter_count,
                 "source_available": source in available}
        key = (event["event_id"], source, occurred, received)
        if key in seen:
            rejected["duplicate"] += 1; continue
        seen.add(key); output.append(event)
    output.sort(key=lambda e: (e["received_s"], e["occurred_s"], e["event_id"]))
    return {"events": output, "available_sources": sorted(available),
            "source_mask": {s: s in available for s in sorted(ALLOWED_SOURCES)},
            "counts": {"input": len(events), "accepted": len(output), "rejected": dict(rejected)}}
