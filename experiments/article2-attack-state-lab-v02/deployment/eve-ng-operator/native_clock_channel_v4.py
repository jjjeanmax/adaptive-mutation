"""Durable, reference-bracketed native clock channel inside the operator TCB.

This is the unchanged fixed Linux clock-loop wire used by the native pilot.
Only native capsules are produced here: at most 32, within a <=60s source epoch.
Clock precision is not an attestation of UTC accuracy or an uncompromised host.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import shlex
import time

CLOCK_LOOP = r'''
import json,sys,time
from pathlib import Path
print(json.dumps({"status":"clock_loop_ready"}),flush=True)
for count,line in enumerate(sys.stdin):
 if count>=64:raise SystemExit(1)
 p=json.loads(line)
 if p=={"stop":True}:break
 if set(p)!={"query_id"} or type(p["query_id"]) is not int:raise SystemExit(2)
 boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
 native=time.time();mono=time.monotonic_ns()
 print(json.dumps({"query_id":p["query_id"],"native_epoch":native,"native_monotonic_ns":mono,"boot_id":boot}),flush=True)
'''
NATIVE_CLOCK_RECEIPT_KIND = "independent_native_v3_clock_acquisition"


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def durable_write(path, raw):
    path = Path(path)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    if os.name == "posix":
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class ActualClockChannel:
    """One owned SSH clock process; original replies survive failed validation.

    At most 63 queries reserve one packet for stop in the unchanged 64-packet
    loop. The native V4 policy uses 27 samples and 26 capsules per asset. Each capsule retains
    the two actual pre-anchors and only its latest received post-poll sample.
    """

    def __init__(self, connection, asset, boot, directory, reference_clock_id,
                 *, wall_ns=time.time_ns, perf_ns=time.perf_counter_ns):
        require(asset in ("DMZ", "INTERNAL"), "native_clock_role_must_be_DMZ_or_INTERNAL")
        self.asset, self.boot = asset, boot
        self.reference_clock_id = reference_clock_id
        self.directory = Path(directory)
        self.directory.mkdir(mode=0o700, exist_ok=False)
        self.wall_ns, self.perf_ns = wall_ns, perf_ns
        self.samples, self.capsules = [], []
        self.sequence, self._capsule_sample_count = 0, 0
        self._native_monotonic_ns = None
        self._closed = False
        before, monotonic = self.wall_ns()/1e9, self.perf_ns()
        self.stdin, stdout, self.stderr = connection.exec_command(
            "sudo -n -- /usr/bin/python3 -u -B -c " + shlex.quote(CLOCK_LOOP), timeout=4)
        self.channel = stdout.channel
        self.stdout = self.channel.makefile("rb")
        try:
            raw = self.stdout.readline(4097)
            after, elapsed = self.wall_ns()/1e9, self.perf_ns()-monotonic
            durable_write(self.directory/"ready.raw", raw)
            self._save("ready-receipt.json", {"kind":"actual_native_clock_transport_ready",
                "reference_before_epoch":before, "reference_after_epoch":after,
                "qpc_duration_ns":elapsed, "raw_sha256":sha(raw), "raw_bytes":len(raw)})
            require(raw.endswith(b"\n") and len(raw) <= 4096 and
                    json.loads(raw) == {"status":"clock_loop_ready"}, "native_clock_loop_not_ready")
        except BaseException:
            self._closed = True
            self.channel.close()
            raise

    def _save(self, name, value):
        durable_write(self.directory/name, canonical(value)+b"\n")

    def sample(self):
        require(not self._closed and self.sequence < 63, "native_clock_query_capacity_or_closed")
        self.sequence += 1
        packet = canonical({"query_id":self.sequence})+b"\n"
        durable_write(self.directory/("query-%03d.json" % self.sequence), packet)
        before, monotonic = self.wall_ns()/1e9, self.perf_ns()
        self.stdin.write(packet.decode("ascii"))
        self.stdin.flush()
        raw = self.stdout.readline(4097)
        after, elapsed = self.wall_ns()/1e9, self.perf_ns()-monotonic
        durable_write(self.directory/("reply-%03d.raw" % self.sequence), raw)
        self._save("reply-%03d-receipt.json" % self.sequence,
            {"kind":"actual_native_clock_query_first_complete_line", "asset_id":self.asset,
             "boot_id":self.boot, "reference_clock_id":self.reference_clock_id,
             "query_id":self.sequence, "reference_before_epoch":before,
             "reference_after_epoch":after, "qpc_duration_ns":elapsed,
             "raw_sha256":sha(raw), "raw_bytes":len(raw)})
        require(raw.endswith(b"\n") and len(raw) <= 4096, "bounded_original_native_clock_packet_required")
        value = json.loads(raw)
        require(set(value) == {"query_id", "native_epoch", "native_monotonic_ns", "boot_id"}
                and type(value["query_id"]) is int and value["query_id"] == self.sequence
                and value["boot_id"] == self.boot, "native_clock_packet_epoch_differs")
        require(type(value["native_epoch"]) in (int, float) and math.isfinite(value["native_epoch"])
                and value["native_epoch"] >= 0 and type(value["native_monotonic_ns"]) is int
                and value["native_monotonic_ns"] >= 0, "native_clock_packet_number_invalid")
        require(0 <= after-before <= .25 and elapsed >= 0 and
                abs(after-before-elapsed/1e9) <= .05, "native_clock_uncertain_or_reference_step")
        if self.samples:
            require(self.samples[-1]["reference_after_epoch"] <= before and
                    self.samples[-1]["native_epoch"] <= value["native_epoch"] and
                    self._native_monotonic_ns <= value["native_monotonic_ns"], "native_clock_regression")
        sample = {"reference_before_epoch":before, "native_epoch":value["native_epoch"],
                  "reference_after_epoch":after}
        self.samples.append(sample)
        self._native_monotonic_ns = value["native_monotonic_ns"]
        return dict(sample)

    def capsule(self):
        require(not self._closed and 2 <= len(self.samples) <= 63 and
                len(self.capsules) < 32 and len(self.samples) > self._capsule_sample_count,
                "native_clock_capsule_capacity_or_new_support_required")
        samples = self.samples[:2]+([self.samples[-1]] if len(self.samples) > 2 else [])
        value = {"schema_version":1, "asset_id":self.asset, "boot_id":self.boot,
                 "method":"reference-bracketed-native-clock", "samples":samples,
                 "valid_raw_start_epoch":samples[0]["native_epoch"],
                 "valid_raw_end_epoch":samples[-1]["native_epoch"]}
        index = len(self.capsules)
        raw = canonical(value)+b"\n"
        require(not self.capsules or raw != self.capsules[-1][0], "repeated_native_clock_capsule")
        before, monotonic = self.wall_ns()/1e9, self.perf_ns()
        durable_write(self.directory/("clock-%03d.json" % index), raw)
        received, elapsed = self.wall_ns()/1e9, self.perf_ns()-monotonic
        receipt = {"schema_version":3, "kind":NATIVE_CLOCK_RECEIPT_KIND, "asset_id":self.asset,
            "boot_id":self.boot, "reference_clock_id":self.reference_clock_id,
            "sha256":sha(raw), "bytes":len(raw), "reference_before_epoch":before,
            "reference_received_epoch":received, "qpc_duration_ns":elapsed}
        receipt_raw = canonical(receipt)+b"\n"
        durable_write(self.directory/("clock-receipt-%03d.json" % index), receipt_raw)
        self.capsules.append((raw, receipt_raw))
        self._capsule_sample_count = len(self.samples)
        return raw, receipt_raw

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            self.stdin.write('{"stop":true}\n')
            self.stdin.flush()
            self.stdin.channel.shutdown_write()
            extra, errors = self.stdout.read(4097), self.stderr.read(4097)
            code = self.channel.recv_exit_status()
            durable_write(self.directory/"close-stdout.raw", extra)
            durable_write(self.directory/"close-stderr.raw", errors)
            self._save("close.json", {"exit_code":code, "stdout_bytes":len(extra),
                                      "stderr_bytes":len(errors)})
            require(code == 0 and not extra and not errors, "native_clock_close_failed")
        finally:
            self.channel.close()
