"""Install files for an explicitly confirmed live policy; never apply nft rules.

Units remain disabled/unstarted until the separate reviewed activation protocol.
All destinations must be absent. Interrupted or previous installations require
manual review, never an implicit upgrade or overwrite.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

from guest_boundary import (CONFIG, HELPER, ROLE_NAMES, Refused, Runtime, digest,
                            ensure_boundary, fingerprint, load_json,
                            normalized_network, secure_file, table_name, validate_batch,
                            validate_profile, expected_forwarding)

UNITS = Path("/etc/systemd/system")
LOAD = "lab02-guest-boundary-load.service"
VERIFY = "lab02-guest-boundary-verify.service"
BUSINESS = {"soc": (), "edge": (), "dmz": ("apache2.service",),
            "internal": ("lab02-api.service", "lab02-db.service", "lab02-ldap.service", "lab02-dns.service"), "mtd": ()}


def validate_confirmation(value, role, batch_sha, kernel_sha, boot_id, now):
    fields = {"schema_version", "status", "role", "table", "boot_id", "batch_sha256", "kernel_fingerprint", "confirmed_epoch"}
    if (not isinstance(value, dict) or set(value) != fields or type(value["schema_version"]) is not int or value["schema_version"] != 1 or
            value["status"] != "fresh_ssh_confirmed" or value["role"] != role or value["table"] != table_name(role) or
            value["boot_id"] != boot_id or value["batch_sha256"] != batch_sha or value["kernel_fingerprint"] != kernel_sha or
            type(value["confirmed_epoch"]) not in (int, float) or not math.isfinite(value["confirmed_epoch"]) or
            not 0 < value["confirmed_epoch"] <= now):
        raise Refused("current_boot_explicit_local_confirmation_required")


def enrollment(role, batch, batch_sha, kernel_sha, confirmation_raw, runtime, boot_id, now, *, edge_routing=False):
    for value in (batch_sha, kernel_sha):
        if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):raise Refused("explicit_reviewed_digests_required")
    if digest(batch) != batch_sha:raise Refused("reviewed_batch_digest_mismatch")
    if type(edge_routing) is not bool or edge_routing and role != "edge":raise Refused("edge_routing_is_explicit_and_edge_only")
    routing_profile = "edge-services-routing-v1" if edge_routing else "nonrouting-v1"
    forwarding = expected_forwarding(role, routing_profile, batch_sha)
    validate_batch(batch, role)
    validate_confirmation(load_json(confirmation_raw), role, batch_sha, kernel_sha, boot_id, now)
    if runtime.tables() != [("inet", table_name(role))]:raise Refused("confirmed_owned_table_must_already_exist")
    if fingerprint(runtime.table(table_name(role)), role) != kernel_sha:raise Refused("reviewed_kernel_fingerprint_mismatch")
    profile = {"schema_version": 1, "role": role, "table": table_name(role), "batch_sha256": batch_sha,
               "kernel_fingerprint": kernel_sha, "identity": runtime.identity(),
               "network": normalized_network(role, runtime.network(), forwarding=forwarding),
               "confirmation_sha256": digest(confirmation_raw), "routing_profile": routing_profile}
    validate_profile(profile)
    # A second independent read catches drift before any installation files are
    # staged. verify refuses an absent table and issues no mutating nft command.
    ensure_boundary(profile, batch, runtime, "verify")
    return profile


def installation_files(profile, batch, confirmation_raw, sources):
    role = validate_profile(profile)
    if digest(batch) != profile["batch_sha256"] or digest(confirmation_raw) != profile["confirmation_sha256"]:
        raise Refused("enrollment_input_changed")
    files = {
        HELPER: (sources["guest_boundary.py"], 0o755),
        CONFIG / "enrollment.json": (json.dumps(profile, indent=2).encode() + b"\n", 0o600),
        CONFIG / "confirmation.json": (confirmation_raw, 0o600),
        CONFIG / "policy.nft": (batch, 0o600),
        UNITS / LOAD: (sources[LOAD], 0o644),
        UNITS / VERIFY: (sources[VERIFY], 0o644),
    }
    network_gate = f"[Unit]\nRequires={LOAD}\nAfter={LOAD}\n".encode()
    files[UNITS / "systemd-networkd.service.d/50-lab02-guest-boundary.conf"] = (network_gate, 0o644)
    service_gate = f"[Unit]\nRequires={VERIFY}\nAfter={VERIFY}\n".encode()
    for service in ("ssh.service", "ssh.socket", *BUSINESS[role]):
        files[UNITS / (service + ".d") / "50-lab02-guest-boundary.conf"] = (service_gate, 0o644)
    return files


def check_service_managers():
    for service in ("nftables.service", "ufw.service", "firewalld.service", "docker.service"):
        completed = subprocess.run(["/usr/bin/systemctl", "show", service,
                                    "--property=LoadState,ActiveState,UnitFileState"], capture_output=True, text=True, timeout=15)
        values = dict(line.split("=", 1) for line in completed.stdout.splitlines() if "=" in line)
        if set(values) != {"LoadState", "ActiveState", "UnitFileState"}:
            raise Refused("firewall_manager_state_unknown")
        if values["LoadState"] == "not-found" and values["ActiveState"] == "inactive":continue
        if (values["LoadState"] not in {"loaded", "masked"} or values["ActiveState"] != "inactive" or
                values["UnitFileState"] not in {"disabled", "masked"}):
            raise Refused("another_firewall_manager_requires_separate_review")
    completed = subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", "systemd-networkd.service"], timeout=15)
    if completed.returncode:raise Refused("only_confirmed_systemd_networkd_guests_supported")


def validate_destinations(files):
    for path in files:
        if path.exists() or path.is_symlink():raise Refused("existing_installation_destination_preserved")
        for parent in path.parents:
            if parent.exists() or parent.is_symlink():
                info = parent.lstat()
                if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                    raise Refused("unsafe_installation_parent")


def install_files(files):
    validate_destinations(files)
    for path, (raw, mode) in files.items():
        for parent in reversed(path.parents):
            if not parent.exists():parent.mkdir(mode=0o700 if parent == CONFIG else 0o755)
        validate_destinations({path: (raw, mode)})
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(descriptor, "wb") as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "install"))
    parser.add_argument("role", choices=ROLE_NAMES)
    parser.add_argument("--batch", required=True, type=Path)
    parser.add_argument("--batch-sha256", required=True)
    parser.add_argument("--kernel-fingerprint", required=True)
    parser.add_argument("--confirmation", required=True, type=Path)
    parser.add_argument("--edge-routing", action="store_true", help="Explicit EDGE services routing v1 only; never writes sysctls")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:raise SystemExit("Run only as root in the confirmed Linux guest")
    try:
        runtime = Runtime()
        batch, confirmation = secure_file(args.batch), secure_file(args.confirmation, 32768)
        profile = enrollment(args.role, batch, args.batch_sha256, args.kernel_fingerprint, confirmation,
                             runtime, Path("/proc/sys/kernel/random/boot_id").read_text().strip(), time.time(), edge_routing=args.edge_routing)
        check_service_managers()
        source_dir = Path(__file__).resolve().parent
        sources = {name: secure_file(source_dir / name) for name in ("guest_boundary.py", LOAD, VERIFY)}
        files = installation_files(profile, batch, confirmation, sources)
        validate_destinations(files)
        if args.action == "install":
            install_files(files)
            ensure_boundary(profile, batch, runtime, "verify")
        print(json.dumps({"kind": "guest_boundary_control_not_observation", "role": args.role,
                          "status": "files_installed_not_enabled_or_reboot_verified" if args.action == "install" else "installation_check_only",
                          "files": {str(path): digest(raw) for path, (raw, _) in files.items()},
                          "nft_rule_changes": False, "services_started_or_restarted": False}))
    except (ValueError, OSError, subprocess.SubprocessError):
        print("Refused installation; preserve any partial files and current rules for console review.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":raise SystemExit(main())
