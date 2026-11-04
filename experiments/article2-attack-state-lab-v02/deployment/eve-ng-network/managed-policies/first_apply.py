"""Explicit initial apply with timed rollback; never flush an existing ruleset.

Run only on the named managed guest, through the pinned SOC SSH path. A fresh
second SSH connection must confirm the policy before the 90-second rollback.
No boot-persistence unit is installed by this helper.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from render_managed_policy import (POLICIES, ROLES, managed_address, render,
                                   runtime_snapshot, ssh_transport, validate_inventory)

ROOT = Path("/var/lib/lab02/managed-firewall")
NFT = "/usr/sbin/nft"


def command(arguments, check=True):
    return subprocess.run(arguments, check=check, capture_output=True, text=True, timeout=20)


def fingerprint(value):
    def clean(item):
        if isinstance(item, dict):
            return {k: clean(v) for k, v in item.items() if k not in {"metainfo", "handle", "packets", "bytes"}}
        if isinstance(item, list):
            return [clean(v) for v in item if not (isinstance(v, dict) and set(v) == {"metainfo"})]
        return item
    return hashlib.sha256(json.dumps(clean(value), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read_table(table):
    return json.loads(command([NFT, "-j", "list", "table", "inet", table]).stdout)


def table_set():
    value = json.loads(command([NFT, "-j", "list", "tables"]).stdout)
    if set(value) != {"nftables"} or not isinstance(value["nftables"], list):
        raise ValueError("Unexpected nft inventory")
    tables = []
    for item in value["nftables"]:
        if set(item) == {"metainfo"}:
            continue
        if set(item) != {"table"}:
            raise ValueError("Unexpected nft inventory item")
        tables.append((item["table"].get("family"), item["table"].get("name")))
    return tables


def current_transport(role):
    connection = ssh_transport(role, os.environ.get("SSH_CONNECTION", ""))
    # Check the asserted inherited transport against an actual established TCP
    # socket. The root caller is trusted; this prevents accidental wrong-host
    # or wrong-transport execution, not a malicious local-root impersonation.
    sockets = command(["ss", "-H", "-tn", "state", "established"]).stdout.splitlines()
    local, peer = f"{connection[2]}:22", f"{connection[0]}:{connection[1]}"
    if not any(len(line.split()) >= 2 and line.split()[-2:] == [local, peer] for line in sockets):
        raise ValueError("Inherited SSH transport has no matching established kernel socket")
    return list(connection)


def private_directory(role, create=False):
    if create:
        ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    for parent in (ROOT, ROOT.parent):
        if parent.is_symlink() or not parent.is_dir() or parent.resolve() != parent or parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022:
            raise ValueError("Firewall evidence parent must be canonical and root-owned")
    if ROOT.stat().st_mode & 0o077:
        raise ValueError("Firewall evidence root must have mode 0700")
    path = ROOT / role
    if create:
        path.mkdir(mode=0o700)
    if path.is_symlink() or not path.is_dir() or path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
        raise ValueError("Expected private root-owned role evidence directory")
    return path


def write_new(path, value):
    with path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(value, indent=2) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    path.chmod(0o600)


def load_pending(directory):
    path = directory / "pending.json"
    if path.is_symlink() or not path.is_file() or path.stat().st_uid != 0 or path.stat().st_mode & 0o077:
        raise ValueError("Missing or unsafe pending evidence")
    return json.loads(path.read_text())


def prepare(role, policy):
    connection = current_transport(role)
    validate_inventory(role, *runtime_snapshot())
    if table_set():
        raise ValueError("Existing nft tables require review; no table will be replaced")
    table = f"lab02_{role}_filter"
    directory = private_directory(role, create=True)
    batch = directory / "first-apply.nft"
    batch.write_text(render(role, policy), encoding="utf-8")
    batch.chmod(0o600)
    command([NFT, "--check", "--file", str(batch)])
    unit = f"lab02-{role}-firewall-rollback"
    # Refuse an existing unit before scheduling anything; do not cancel another
    # operator's rollback. systemd-run creates the timer atomically by name.
    for suffix in (".timer", ".service"):
        existing = command(["systemctl", "show", unit + suffix, "--property=LoadState", "--value"], check=False)
        if existing.stdout.strip() not in {"", "not-found"}:
            raise ValueError("Existing rollback unit requires separate review")
    started = time.time()
    command(["systemd-run", "--quiet", "--unit=" + unit, "--on-active=90s",
             NFT, "delete", "table", "inet", table])
    command(["systemctl", "is-active", "--quiet", unit + ".timer"])
    try:
        command([NFT, "--file", str(batch)])
    except Exception:
        # Keep rollback armed even on timeout: the kernel transaction may have
        # committed before userspace observed the error. Only a fresh successful
        # confirmation is allowed to cancel this guard.
        raise
    evidence = {"schema_version": 1, "role": role, "policy": policy, "table": table,
                "rollback_unit": unit, "created_epoch": started,
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                "first_ssh_transport": connection, "batch_sha256": hashlib.sha256(batch.read_bytes()).hexdigest(),
                "kernel_fingerprint": fingerprint(read_table(table))}
    write_new(directory / "pending.json", evidence)
    print(json.dumps({"status": "applied_pending_fresh_ssh_confirmation", "role": role,
                      "rollback_after_seconds": 90, "confirm_before_seconds": 60,
                      "next": "Open a fresh pinned SSH connection through SOC and run confirm."}))


def confirm(role):
    connection = current_transport(role)
    validate_inventory(role, *runtime_snapshot())
    directory = private_directory(role)
    evidence = load_pending(directory)
    if evidence.get("schema_version") != 1 or evidence.get("role") != role:
        raise ValueError("Unexpected pending evidence")
    if connection == evidence["first_ssh_transport"]:
        raise ValueError("Confirmation requires a separate fresh SSH connection")
    if evidence["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        raise ValueError("Guest rebooted; pending apply cannot be confirmed")
    if not 0 <= time.time() - evidence["created_epoch"] < 60:
        raise ValueError("Confirmation window expired; retain the timed rollback")
    table = f"lab02_{role}_filter"
    if evidence["table"] != table or table_set() != [("inet", table)]:
        raise ValueError("Unexpected nft table set")
    batch = directory / "first-apply.nft"
    if batch.is_symlink() or hashlib.sha256(batch.read_bytes()).hexdigest() != evidence["batch_sha256"]:
        raise ValueError("Staged batch changed")
    if fingerprint(read_table(table)) != evidence["kernel_fingerprint"]:
        raise ValueError("Installed rules changed; retain the timed rollback")
    unit = f"lab02-{role}-firewall-rollback"
    if evidence["rollback_unit"] != unit:
        raise ValueError("Unexpected rollback unit")
    command(["systemctl", "is-active", "--quiet", unit + ".timer"])
    # A 30-second safety margin prevents cancellation at the timer deadline.
    command(["systemctl", "stop", unit + ".timer"])
    evidence["confirmed_epoch"] = time.time()
    write_new(directory / "confirmed.json", evidence)
    print(json.dumps({"status": "fresh_ssh_confirmed", "role": role,
                      "persistence_installed": False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "confirm"))
    parser.add_argument("role", choices=ROLES)
    parser.add_argument("--policy", choices=POLICIES, default="bootstrap")
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:
        raise SystemExit("Run as root only inside the intended Linux guest")
    os.umask(0o077)
    try:
        if args.action == "prepare":
            prepare(args.role, args.policy)
        else:
            confirm(args.role)
    except (ValueError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"Refused or failed: {exc}. No existing ruleset was flushed; inspect retained evidence and rollback timer.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
