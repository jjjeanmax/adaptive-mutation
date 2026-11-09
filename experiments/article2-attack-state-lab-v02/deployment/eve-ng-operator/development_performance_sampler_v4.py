"""Optional DEV-only guest resource observer; never estimator features or source evidence.

Run in a separate root process with one JSON request on stdin. It reads only
aggregate proc/sysfs counters and selected systemd identities, keeps samples in
RAM, and emits one bounded numeric JSON reply. No files or services are changed.
The fixed 60 s / 1 Hz schedule belongs to this observer, not the source/client.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import uuid

DURATION_SECONDS = 60
PERIOD_NS = 1_000_000_000
REMOTE_ALARM_SECONDS = 65
MAX_REPLY_BYTES = 262_144
VM_FIELDS = (
    "pgmajfault", "pswpin", "pswpout", "pgscan_kswapd", "pgscan_direct",
    "pgsteal_kswapd", "pgsteal_direct", "oom_kill", "allocstall_dma",
    "allocstall_dma32", "allocstall_normal", "allocstall_movable",
)
STAT_FIELDS = ("ctxt", "processes", "procs_running", "procs_blocked", "btime")
UNITS = {
    "EVE": ("mysql.service", "capdog.service"),
    "DMZ": ("lab02-data-agent-v3.service", "apache2.service"),
    "INTERNAL": ("lab02-data-agent-v3.service", "lab02-api-v3.service"),
}


def need(value, reason):
    if not value:
        raise ValueError(reason)


def unsigned(token):
    need(type(token) is str and re.fullmatch(r"[0-9]+", token) is not None, "unsigned_counter_required")
    number = int(token)
    need(number <= 2**64 - 1, "counter_uint64_bound")
    return number


def proc_stat(text):
    rows = {row.split()[0]: row.split()[1:] for row in text.splitlines() if row.split()}
    need("cpu" in rows and 4 <= len(rows["cpu"]) <= 10, "aggregate_cpu_shape_required")
    result = {"cpu_ticks_in_kernel_field_order": [unsigned(x) for x in rows["cpu"]]}
    for name in STAT_FIELDS:
        values = rows.get(name)
        need(values is None or len(values) == 1, "single_stat_counter_required")
        result[name] = None if values is None else unsigned(values[0])
    return result


def proc_vmstat(text):
    rows = {}
    for row in text.splitlines():
        fields = row.split()
        if fields and fields[0] in VM_FIELDS:
            need(len(fields) == 2 and fields[0] not in rows, "unique_vmstat_counter_required")
            rows[fields[0]] = unsigned(fields[1])
    return {name: rows.get(name) for name in VM_FIELDS}


def proc_pressure(text):
    result = {"some": None, "full": None}
    for row in text.splitlines():
        fields = row.split()
        need(fields and fields[0] in result and result[fields[0]] is None, "unique_PSI_row_required")
        values = dict(field.split("=", 1) for field in fields[1:])
        need(set(values) == {"avg10", "avg60", "avg300", "total"}, "PSI_counter_shape_required")
        converted = {"total_microseconds": unsigned(values["total"])}
        for name in ("avg10", "avg60", "avg300"):
            number = float(values[name])
            need(math.isfinite(number) and 0 <= number <= 100, "finite_PSI_percentage_required")
            converted[name] = number
        result[fields[0]] = converted
    return result


def proc_diskstats(text, devices):
    result = {device: None for device in devices}
    for row in text.splitlines():
        fields = row.split()
        need(len(fields) >= 3, "diskstats_row_shape_required")
        device = str(unsigned(fields[0])) + ":" + str(unsigned(fields[1]))
        if device not in result:
            continue
        need(result[device] is None and re.fullmatch(r"[A-Za-z0-9_.!+-]{1,64}", fields[2]), "unique_bound_disk_required")
        need(11 <= len(fields[3:]) <= 32, "bounded_disk_counter_vector_required")
        result[device] = {"name": fields[2], "counters_in_kernel_field_order": [unsigned(x) for x in fields[3:]]}
    return result


def bounded_text(path, maximum):
    with Path(path).open("rb") as stream:
        raw = stream.read(maximum + 1)
    need(len(raw) <= maximum, "public_numeric_input_bound")
    return raw.decode("ascii")


def optional_counters(path, maximum, parser):
    try:
        return {"status": "read", "values": parser(bounded_text(path, maximum))}
    except OSError as error:
        return {"status": "unavailable", "errno": error.errno, "values": None}
    except (UnicodeError, ValueError):
        return {"status": "invalid_or_bounded", "values": None}


def device_binding():
    root = os.stat("/").st_dev
    root_id = f"{os.major(root)}:{os.minor(root)}"
    devices = {}
    pending = [(Path("/sys/dev/block") / root_id, "root_filesystem")]
    while pending:
        link, relation = pending.pop(0)
        try:
            resolved = link.resolve(strict=True)
            need(str(resolved).startswith("/sys/devices/"), "kernel_block_device_path_required")
            dev = bounded_text(resolved / "dev", 32).strip()
            need(re.fullmatch(r"[0-9]+:[0-9]+", dev) is not None, "kernel_device_number_required")
            if dev in devices:
                continue
            need(len(devices) < 8, "observer_device_count_bound")
            devices[dev] = {"name": resolved.name, "relation": relation}
            if (resolved / "partition").exists():
                pending.append((resolved.parent, "partition_parent"))
            slaves = resolved / "slaves"
            if slaves.is_dir():
                pending.extend((child, "root_backing_slave") for child in sorted(slaves.iterdir()))
        except FileNotFoundError:
            if relation == "root_filesystem":
                return {"root_device": root_id, "devices": {}, "status": "root_sysfs_unavailable"}
            raise
    return {"root_device": root_id, "devices": devices, "status": "observed_sysfs_binding_not_external_device_qualification"}


def unit_identities(asset):
    try:
        result = subprocess.run(
            ["/usr/bin/systemctl", "show", "--no-pager", "--property=Id,LoadState,ActiveState,SubState,MainPID,InvocationID", *UNITS[asset]],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=1.5,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"},
        )
        need(len(result.stdout) <= 32768 and len(result.stderr) <= 8192, "unit_metadata_output_bound")
        if result.returncode:
            return {"status": "unavailable", "exit_code": result.returncode}
        rows = {}
        for block in result.stdout.decode("ascii").strip().split("\n\n"):
            values = dict(row.split("=", 1) for row in block.splitlines() if "=" in row)
            if values.get("Id") in UNITS[asset]:
                rows[values["Id"]] = values
        return {"status": "read", "units": rows}
    except (OSError, subprocess.TimeoutExpired, UnicodeError, ValueError):
        return {"status": "unavailable_no_error_body_exported"}


def numeric_sample(devices):
    return {
        "stat": optional_counters("/proc/stat", 65536, proc_stat),
        "vmstat": optional_counters("/proc/vmstat", 65536, proc_vmstat),
        "pressure": {name: optional_counters("/proc/pressure/" + name, 4096, proc_pressure) for name in ("cpu", "io", "memory")},
        "diskstats": optional_counters("/proc/diskstats", 65536, lambda text: proc_diskstats(text, devices)),
    }


def scheduled_samples(read_sample, records, *, mono=time.monotonic_ns, wall=time.time_ns, sleep=time.sleep, duration_seconds=DURATION_SECONDS):
    """Record missed slots explicitly; never issue catch-up sampling bursts."""
    anchor = mono()
    previous = anchor
    for slot in range(duration_seconds + 1):
        due = anchor + slot * PERIOD_NS
        now = mono()
        need(now >= previous, "observer_monotonic_clock_regressed")
        if now < due:
            sleep((due - now) / PERIOD_NS)
        started = mono()
        need(started >= now and started >= due, "observer_monotonic_schedule_invalid")
        row = {"slot": slot, "due_monotonic_ns": due, "noticed_monotonic_ns": started, "noticed_wall_ns": wall(), "dispatch_jitter_ns": started - due}
        if started >= due + PERIOD_NS:
            row.update(missing=True, reason="observer_slot_missed_no_catchup")
        else:
            row.update(missing=False, counters=read_sample())
            row["read_finished_monotonic_ns"] = mono()
            row["read_finished_wall_ns"] = wall()
            need(row["read_finished_monotonic_ns"] >= started, "observer_read_clock_regressed")
        records.append(row)
        previous = mono()
    return anchor


def validate_request(request):
    need(type(request) is dict and set(request) <= {"asset", "expected_boot_id", "attachment_id", "source_rotation_receipt_sha256_raw", "expected_root_device"}, "closed_public_observer_request_required")
    need(request.get("asset") in UNITS, "explicit_observer_asset_required")
    for key in ("expected_boot_id", "attachment_id"):
        need(type(request.get(key)) is str and str(uuid.UUID(request[key])) == request[key] and uuid.UUID(request[key]).int != 0, "canonical_observer_UUID_required")
    need(type(request.get("source_rotation_receipt_sha256_raw")) is str and re.fullmatch(r"[0-9a-f]{64}", request["source_rotation_receipt_sha256_raw"]) is not None, "explicit_after_rotation_receipt_digest_required")
    device = request.get("expected_root_device")
    need(device is None or (type(device) is str and re.fullmatch(r"[0-9]+:[0-9]+", device) is not None), "explicit_or_unknown_root_device_required")


def collect(request, result):
    validate_request(request)
    need(os.geteuid() == 0, "separate_root_observer_required")
    boot = bounded_text("/proc/sys/kernel/random/boot_id", 128).strip()
    need(boot == request["expected_boot_id"], "observer_expected_boot_required")
    binding = device_binding()
    need(request.get("expected_root_device") in (None, binding["root_device"]), "observer_expected_root_device_mismatch")
    before = unit_identities(request["asset"])
    result.update(kind="optional_DEV_numeric_performance_observer_v4", asset=request["asset"], boot_id=boot, request_binding=request, device_binding_before=binding, unit_identities_before=before, unit_changes_are_diagnostic_not_source_admission=True, samples=[], duration_seconds=DURATION_SECONDS, period_ns=PERIOD_NS, clock_ticks_per_second=os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else None, page_size_bytes=os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else None, independent_clock_proof=False, source_native_UID62020_not_used=True, files_or_services_changed=False, detector_features_or_state_truth=False, potential_observer_effect_not_excluded=True)
    result["anchor_monotonic_ns"] = scheduled_samples(lambda: numeric_sample(binding["devices"]), result["samples"])
    result["device_binding_after"] = device_binding()
    result["unit_identities_after"] = unit_identities(request["asset"])
    result["unit_identities_changed"] = before != result["unit_identities_after"]
    result["boot_unchanged"] = bounded_text("/proc/sys/kernel/random/boot_id", 128).strip() == boot
    result["device_binding_unchanged"] = result["device_binding_after"] == binding
    need(result["boot_unchanged"] and result["device_binding_unchanged"], "observer_boot_or_root_device_changed")
    result["status"] = "complete_diagnostic_observer_NOT_source_qualification"


def main():
    def expired(*_):
        raise TimeoutError("observer_remote_alarm65")
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(REMOTE_ALARM_SECONDS)
    result = {"status": "HOLD_diagnostic_only", "remote_alarm_seconds": REMOTE_ALARM_SECONDS}
    try:
        raw = sys.stdin.buffer.read(4097)
        need(len(raw) <= 4096, "observer_request_bound")
        collect(json.loads(raw), result)
    except (ValueError, OSError, TimeoutError, KeyError) as error:
        result["error_type"] = type(error).__name__
        result["reason"] = str(error) if type(error) in (ValueError, TimeoutError) else "observer_public_metadata_unavailable"
    finally:
        signal.alarm(0)
    raw = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"
    if len(raw) > MAX_REPLY_BYTES:
        raw = b'{"status":"HOLD_diagnostic_reply_bound","samples_exported":false}\n'
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()
    if result["status"] != "complete_diagnostic_observer_NOT_source_qualification":
        raise SystemExit(21)


if __name__ == "__main__":
    main()
