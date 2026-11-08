"""V4f transport classification; the V4 wire, clock guards and capsules stay intact.

Only a complete, identified, monotone packet with RTT > .25s and wall/QPC
agreement <= .05s may be deferred. It never becomes a clock sample. This
module neither retries a query nor grants source admission.
"""
from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path

import api_clock_channel_v4 as original

ORIGINAL_CLOCK_SHA256 = "e08e9b22a94e3984ed49f891c2c8fee37f7d506b61d8c0e82ba22147b8bfb719"


def _pinned_original():
    original.require(hashlib.sha256(Path(original.__file__).read_bytes()).hexdigest() ==
                     ORIGINAL_CLOCK_SHA256, "original_API_clock_source_changed")


def observed_packet(directory, sequence, boot, reference_clock_id):
    """Read the ORIGINAL packet/first receipt, without converting it to authority."""
    raw = (Path(directory)/("reply-%03d.raw" % sequence)).read_bytes()
    receipt_raw = (Path(directory)/("reply-%03d-receipt.json" % sequence)).read_bytes()
    receipt = json.loads(receipt_raw)
    original.require(raw.endswith(b"\n") and len(raw) <= 4096,
                     "bounded_original_API_clock_packet_required")
    value = json.loads(raw)
    original.require(set(value) == {"query_id", "native_epoch", "native_monotonic_ns", "boot_id"}
        and type(value["query_id"]) is int and value["query_id"] == sequence
        and value["boot_id"] == boot, "API_clock_packet_epoch_differs")
    original.require(type(value["native_epoch"]) in (int, float) and
        math.isfinite(value["native_epoch"]) and value["native_epoch"] >= 0 and
        type(value["native_monotonic_ns"]) is int and value["native_monotonic_ns"] >= 0,
        "API_clock_packet_number_invalid")
    original.require(receipt["kind"] == "actual_API_clock_query_first_complete_line" and
        receipt["asset_id"] == "INTERNAL" and receipt["boot_id"] == boot and
        receipt["reference_clock_id"] == reference_clock_id and
        type(receipt["query_id"]) is int and receipt["query_id"] == sequence and
        receipt["raw_sha256"] == original.sha(raw) and receipt["raw_bytes"] == len(raw),
        "API_clock_original_packet_receipt_differs")
    before, after, qpc = (receipt[k] for k in
        ("reference_before_epoch", "reference_after_epoch", "qpc_duration_ns"))
    original.require(all(type(v) in (int, float) and math.isfinite(v) for v in (before, after))
        and type(qpc) is int and qpc >= 0 and 0 <= before <= after and
        abs(after-before-qpc/1e9) <= .05, "API_clock_uncertain_or_reference_step")
    return {"query_id":sequence, "native_epoch":value["native_epoch"],
        "native_monotonic_ns":value["native_monotonic_ns"],
        "reference_before_epoch":before, "reference_after_epoch":after,
        "qpc_duration_ns":qpc, "raw_sha256":original.sha(raw),
        "receipt_sha256":original.sha(receipt_raw)}


def check_observed_order(previous, current):
    if previous is not None:
        original.require(previous["reference_after_epoch"] <= current["reference_before_epoch"]
            and previous["native_epoch"] <= current["native_epoch"]
            and previous["native_monotonic_ns"] <= current["native_monotonic_ns"],
            "API_clock_regression_including_deferred_packet")


class DeferringActualClockChannelV4f(original.ActualClockChannel):
    """Two mandatory good anchors, then at most ONE query per scheduled poll."""
    def __init__(self, *args, **kwargs):
        _pinned_original()
        self.observed_packets = []
        super().__init__(*args, **kwargs)

    def _sample(self, allow_slow):
        try:
            sample = super().sample()
        except ValueError as error:
            if not allow_slow or str(error) != "API_clock_uncertain_or_reference_step":
                raise
            packet = observed_packet(self.directory, self.sequence, self.boot, self.reference_clock_id)
            original.require(packet["reference_after_epoch"]-packet["reference_before_epoch"] > .25,
                             "API_clock_failure_not_a_deferrable_slow_packet")
            check_observed_order(self.observed_packets[-1] if self.observed_packets else None, packet)
            packet["status"] = "deferred_RTT_above_0.25_not_clock_support"
            self.observed_packets.append(packet)
            self._save("deferred-%03d.json" % self.sequence, packet)
            return None
        packet = observed_packet(self.directory, self.sequence, self.boot, self.reference_clock_id)
        check_observed_order(self.observed_packets[-1] if self.observed_packets else None, packet)
        packet["status"] = "accepted_original_clock_sample"
        self.observed_packets.append(packet)
        return sample

    def sample(self):
        return self._sample(False)

    def sample_after_poll(self):
        return self._sample(True)
