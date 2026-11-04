"""Render one inventory-bound bridge INPUT guard; never change live networking.

The operator supplies names observed on the actual EVE host. With
--check-runtime, this program additionally validates Linux bridge membership,
addresses and table absence using read-only commands. The emitted batch still
needs `nft --check --file` and an explicitly separate operator apply step.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
from uuid import UUID


ROLES = ("EXT", "DMZ", "USERS", "SERVERS", "MGMT", "SOC-NET")
IFNAME = re.compile(r"[A-Za-z0-9_.-]{1,15}\Z")
MODE = "all_internal_no_host_address"
MAX_BYTES = 65536


def exact_keys(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{label} must have exactly: {', '.join(keys)}")


def interface_name(value):
    if not isinstance(value, str) or not IFNAME.fullmatch(value) or value in {".", ".."}:
        raise ValueError("Invalid literal Linux interface name")
    if value == "lo" or re.match(r"^(?:pnet[0-9]*|nat[0-9]*|docker[0-9]*|virbr[0-9]*|br-)", value):
        raise ValueError("Host uplink/Docker/default bridge cannot be a Lab02 internal interface")
    return value


def no_duplicate_objects(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def validate_inventory(value):
    exact_keys(value, ("schema_version", "lab_path", "lab_uuid", "observed_at_utc", "mode", "networks"), "inventory")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise ValueError("Unsupported inventory schema_version")
    if value["lab_path"] != "/Lab02.unl" or value["mode"] != MODE:
        raise ValueError("This guard supports the actual Lab02 and all-internal unnumbered mode only")
    try:
        parsed = UUID(value["lab_uuid"])
    except (TypeError, ValueError, AttributeError) as error:
        raise ValueError("lab_uuid must be a canonical nonzero UUID") from error
    if parsed.int == 0 or str(parsed) != value["lab_uuid"]:
        raise ValueError("lab_uuid must be a canonical nonzero UUID")
    try:
        observed = datetime.fromisoformat(value["observed_at_utc"].replace("Z", "+00:00"))
    except (TypeError, ValueError, AttributeError) as error:
        raise ValueError("observed_at_utc must be an explicit UTC timestamp") from error
    if observed.utcoffset() is None or observed.utcoffset().total_seconds() != 0:
        raise ValueError("observed_at_utc must be an explicit UTC timestamp")
    networks = value["networks"]
    exact_keys(networks, ROLES, "networks")
    names, ports, ids = set(), set(), set()
    for role in ROLES:
        item = networks[role]
        exact_keys(item, ("eve_network_id", "ifname", "ifindex", "ports"), role)
        if type(item["eve_network_id"]) is not int or not 0 < item["eve_network_id"] < 2**31:
            raise ValueError(f"{role}: expected actual positive integer EVE network ID")
        if type(item["ifindex"]) is not int or not 0 < item["ifindex"] < 2**31:
            raise ValueError(f"{role}: expected actual positive integer interface index")
        name = interface_name(item["ifname"])
        if name in names or item["eve_network_id"] in ids:
            raise ValueError("Each role must have a distinct observed bridge and EVE network ID")
        names.add(name)
        ids.add(item["eve_network_id"])
        if not isinstance(item["ports"], list) or not 1 <= len(item["ports"]) <= 32:
            raise ValueError(f"{role}: expected a nonempty observed port list")
        for port in item["ports"]:
            port = interface_name(port)
            if port in ports or port in names:
                raise ValueError("Duplicate/overlapping bridge port in inventory")
            ports.add(port)
    if names & ports:
        raise ValueError("A guarded bridge cannot also be a bridge port")
    return value


def load_inventory(path):
    path = Path(path)
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > MAX_BYTES:
        raise ValueError("Inventory must be a single regular file of at most 64 KiB")
    with path.open(encoding="utf-8") as stream:
        return validate_inventory(json.load(stream, object_pairs_hook=no_duplicate_objects))


def table_name(inventory):
    return "lab02_host_" + UUID(inventory["lab_uuid"]).hex


def render(inventory):
    validate_inventory(inventory)
    table = table_name(inventory)
    bridges = ", ".join(json.dumps(inventory["networks"][role]["ifname"]) for role in ROLES)
    owner = "Lab02 host-delivery guard v1: " + inventory["lab_uuid"]
    return (
        "# Inventory-bound initial creation only. Review and nft --check before applying.\n"
        f"create table bridge {table} {{ comment {json.dumps(owner)}; }}\n"
        f"add set bridge {table} guarded_bridges {{ type ifname; elements = {{ {bridges} }}; }}\n"
        f"add chain bridge {table} host_delivery {{ type filter hook input priority -200; policy accept; }}\n"
        f"add rule bridge {table} host_delivery meta ibrname @guarded_bridges counter drop "
        'comment "Block host delivery from all Lab02 internal bridges"\n'
    )


def run_json(command):
    completed = subprocess.run(command, check=True, capture_output=True, text=True, timeout=15)
    return json.loads(completed.stdout)


def validate_runtime(inventory, links, addresses, tables):
    """Check observed Linux state without applying rules or altering sysctls."""
    validate_inventory(inventory)
    if not isinstance(links, list) or not isinstance(addresses, list):
        raise ValueError("Unsupported iproute2 JSON response")
    by_name = {item["ifname"]: item for item in links}
    by_index = {item["ifindex"]: item["ifname"] for item in links}
    addr_by_name = {item["ifname"]: item.get("addr_info", []) for item in addresses}
    actual_members = {}
    for link in links:
        master = link.get("master")
        if type(master) is int:
            master = by_index.get(master)
        if master is not None:
            actual_members.setdefault(master, set()).add(link["ifname"])
    for role in ROLES:
        item = inventory["networks"][role]
        name = item["ifname"]
        actual = by_name.get(name)
        if actual is None or actual.get("linkinfo", {}).get("info_kind") != "bridge":
            raise ValueError(f"{role}: observed interface is not an actual Linux bridge")
        if actual.get("ifindex") != item["ifindex"]:
            raise ValueError(f"{role}: interface index changed; refresh actual lab inventory")
        if name not in addr_by_name or addr_by_name[name]:
            raise ValueError(f"{role}: bridge must have no host IPv4 or IPv6 address, including link-local")
        if actual_members.get(name, set()) != set(item["ports"]):
            raise ValueError(f"{role}: actual bridge ports differ; do not guess or reuse stale membership")
        for port in item["ports"]:
            actual_port = by_name.get(port, {})
            if actual_port.get("linkinfo", {}).get("info_kind") != "tun":
                raise ValueError(f"{role}: port {port} is not an observed TAP/TUN device")
            if actual_port.get("linkinfo", {}).get("info_data", {}).get("type") != "tap":
                raise ValueError(f"{role}: port {port} must be a TAP device, not an IP tunnel")
            if port not in addr_by_name or addr_by_name[port]:
                raise ValueError(f"{role}: TAP {port} must have no host IPv4 or IPv6 address")
    if not isinstance(tables, dict) or not isinstance(tables.get("nftables"), list):
        raise ValueError("Unsupported nftables JSON table response")
    for record in tables["nftables"]:
        if not isinstance(record, dict) or set(record) not in ({"metainfo"}, {"table"}):
            raise ValueError("Unrecognized nftables table-list object; manual review required")
        if "metainfo" in record:
            continue
        item = record["table"]
        if not isinstance(item, dict) or item.get("family") != "bridge" or not isinstance(item.get("name"), str):
            raise ValueError("Unexpected table in bridge-family list; manual review required")
        if item["name"] == table_name(inventory):
            raise ValueError("Guard table already exists: inspect it; automatic replace/flush is refused")
        raise ValueError("Unreviewed existing bridge-family table; preserve and review it before applying this guard")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--check-runtime", action="store_true", help="Read actual EVE host interfaces and table list; never apply")
    args = parser.parse_args(argv)
    try:
        inventory = load_inventory(args.inventory)
        if args.check_runtime:
            if sys.platform != "linux" or os.geteuid() != 0:
                raise ValueError("Runtime checking requires root on the Linux EVE host")
            validate_runtime(inventory, run_json(["ip", "-j", "-d", "link", "show"]),
                             run_json(["ip", "-j", "address", "show"]),
                             run_json(["nft", "-j", "list", "tables", "bridge"]))
        sys.stdout.write(render(inventory))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"Guard refused: {error}. No live networking was changed.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
