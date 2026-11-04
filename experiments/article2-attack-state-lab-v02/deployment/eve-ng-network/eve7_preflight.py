"""Read-only, explicitly reviewed EVE7 TAP/BPF/veth host-guard preflight.

The legacy strict TAP bridge validator is unchanged. This separate path admits
only one reviewed EVE7 boot fingerprint and verifies every actual NIC through
the n0 redirect map. It never applies nftables, changes addresses or loads
modules. An optional exclusive candidate-file write uses the original renderer.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

from render_host_guard import ROLES, interface_name, load_inventory, render, table_name, validate_inventory

PROG_FIELDS = ("id", "type", "name", "tag", "gpl_compatible", "loaded_at", "uid", "orphaned",
               "bytes_xlated", "jited", "bytes_jited", "bytes_memlock", "map_ids")
MAP_FIELDS = ("id", "type", "name", "flags", "bytes_key", "bytes_value", "max_entries", "bytes_memlock", "frozen")
PLAN = {
    1: [("50:00:00:01:00:00", "CLOUD0"), ("50:00:00:01:00:01", "MGMT"), ("50:00:00:01:00:02", "SOC-NET")],
    2: [("52:54:20:02:07:00", "MGMT")],
    3: [(f"52:54:20:02:03:{i:02x}", role) for i, role in enumerate(("MGMT", "EXT", "DMZ", "USERS", "SERVERS", "SOC-NET"))],
    4: [("52:54:20:02:04:00", "MGMT"), ("52:54:20:02:04:01", "DMZ")],
    5: [("52:54:20:02:05:00", "MGMT"), ("52:54:20:02:05:01", "SERVERS")],
    6: [("52:54:20:02:02:00", "USERS")],
    7: [("52:54:20:02:01:00", "EXT")],
}
LEGACY_MODULES = {"ebtables", "ebtable_broute", "ebtable_filter", "ebtable_nat"}


def normalized(value, ignored=("handle",)):
    if isinstance(value, list):
        return [normalized(item, ignored) for item in value if not isinstance(item, dict) or "metainfo" not in item]
    if isinstance(value, dict):
        return {key: normalized(item, ignored) for key, item in value.items() if key not in ignored}
    return value


def digest_json(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load_fingerprint(path):
    path = Path(path)
    info = path.lstat()
    if path.is_symlink() or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 262144:
        raise ValueError("Fingerprint must be one regular reviewed file <=256KiB")
    fingerprint = json.loads(path.read_text(encoding="utf-8"))
    required = {"schema_version", "scope", "observed_at_utc", "guard_source_sha256", "bpftool", "program",
                "program_xlated_sha256", "map", "vendor_tables", "sysctls", "tc_ingress", "qdiscs"}
    if not isinstance(fingerprint, dict) or set(fingerprint) != required or type(fingerprint["schema_version"]) is not int or fingerprint["schema_version"] != 1:
        raise ValueError("Unknown reviewed EVE7 fingerprint schema")
    if fingerprint["scope"] != "one_reviewed_eve7_boot_no_rule_mutation":
        raise ValueError("Fingerprint is not the explicit EVE7 boot review")
    return fingerprint


def read(command):
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=15).stdout


def read_json(command):
    return json.loads(read(command))


def collect(fingerprint, inventory):
    """Read only; no UNL, API, broad process arguments or aggregate export."""
    bpftool = fingerprint["bpftool"]["path"]
    if hashlib.sha256(Path(bpftool).read_bytes()).hexdigest() != fingerprint["bpftool"]["sha256"]:
        raise ValueError("Reviewed existing bpftool binary changed")
    links = read_json(["ip", "-j", "-d", "link", "show"])
    by_name = {link["ifname"]: link for link in links}
    by_index = {link["ifindex"]: link for link in links}
    program = read_json([bpftool, "-j", "prog", "show", "pinned", "/sys/fs/bpf/eve_n0"])
    map_info = read_json([bpftool, "-j", "map", "show", "pinned", "/sys/fs/bpf/eve_n0p"])
    entries = read_json([bpftool, "-j", "map", "dump", "pinned", "/sys/fs/bpf/eve_n0p"])
    pairs = {}
    for entry in entries:
        key = int.from_bytes(bytes(int(x, 16) for x in entry["key"]), "little")
        target = int.from_bytes(bytes(int(x, 16) for x in entry["value"]), "little")
        if key in pairs:
            raise ValueError("Duplicate n0 redirect-map key")
        pairs[key] = target
    nodes, path_devices = [], set()
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if not (proc / "comm").read_text().startswith("qemu-system"):
                continue
            cwd = Path(os.readlink(proc / "cwd"))
            if not str(cwd).startswith("/opt/unetlab/tmp/0/"):
                continue
            argv = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
            devices, netdevs = {}, {}
            for index, option in enumerate(argv[:-1]):
                if option not in {"-device", "-netdev"}:
                    continue
                data = dict(part.split("=", 1) for part in argv[index + 1].split(",")[1:] if "=" in part)
                if option == "-device" and "mac" in data:
                    if data["netdev"] in devices:
                        raise ValueError("Duplicate QEMU NIC netdev")
                    devices[data["netdev"]] = data["mac"]
                if option == "-netdev":
                    if not argv[index + 1].startswith("tap,") or data["id"] in netdevs:
                        raise ValueError("Unknown/duplicate QEMU network backend")
                    netdevs[data["id"]] = data["ifname"]
            if set(devices) != set(netdevs):
                raise ValueError("QEMU device/backend bindings differ")
            nics = [{"netdev": key, "mac": devices[key], "tap": value} for key, value in netdevs.items()]
            nodes.append({"node_id": int(cwd.name), "lab_uuid": cwd.parent.name, "nics": nics})
            for nic in nics:
                tap = by_name[nic["tap"]]
                pun = by_index[pairs[tap["ifindex"]]]
                bun = by_name[pun["link"]]
                path_devices.update((tap["ifname"], pun["ifname"], bun["ifname"]))
        except (FileNotFoundError, ProcessLookupError, PermissionError) as error:
            raise ValueError("QEMU/interface lifecycle changed during preflight") from error
    tables = read_json(["nft", "-j", "list", "tables", "bridge"])
    table_contents = {}
    for item in tables.get("nftables", []):
        if "table" in item:
            name = item["table"]["name"]
            table_contents[name] = read_json(["nft", "-j", "list", "table", "bridge", name])
    path_devices.update(item["ifname"] for item in inventory["networks"].values())
    tc = {}
    for name in sorted(path_devices):
        interface_name(name)
        tc[name] = {"qdisc": read_json(["tc", "-j", "qdisc", "show", "dev", name]),
                    "ingress": read_json(["tc", "-j", "filter", "show", "dev", name, "ingress"]),
                    "egress": read_json(["tc", "-j", "filter", "show", "dev", name, "egress"])}
    return {"links": links, "addresses": read_json(["ip", "-j", "address", "show"]),
            "nodes": nodes, "pairs": pairs, "program": program, "map": map_info,
            "program_xlated_sha256": hashlib.sha256(read([bpftool, "prog", "dump", "xlated", "id", str(program["id"])]).encode()).hexdigest(),
            "tables": table_contents, "tc": tc,
            "sysctls": {name: Path(name).read_text().strip() if Path(name).exists() else None for name in fingerprint["sysctls"]},
            "legacy_modules": sorted({line.split()[0] for line in Path("/proc/modules").read_text().splitlines()} & LEGACY_MODULES)}


def validate_owned_guard(inventory, value):
    """Exact owned objects; counters may advance, other policy may not change."""
    name = table_name(inventory)
    entries = normalized(value)["nftables"]
    objects = {}
    for item in entries:
        if not isinstance(item, dict) or len(item) != 1:
            raise ValueError("Unknown owned guard object")
        kind = next(iter(item))
        if kind in objects or kind not in {"table", "set", "chain", "rule"}:
            raise ValueError("Unexpected/duplicate owned guard object")
        objects[kind] = item[kind]
    if set(objects) != {"table", "set", "chain", "rule"}:
        raise ValueError("Owned guard object set differs")
    owner = "Lab02 host-delivery guard v1: " + inventory["lab_uuid"]
    if objects["table"] != {"family": "bridge", "name": name, "comment": owner}:
        raise ValueError("Owned guard UUID/table differs")
    expected_set = {"family": "bridge", "table": name, "name": "guarded_bridges", "type": "ifname",
                    "elem": sorted(item["ifname"] for item in inventory["networks"].values())}
    actual_set = dict(objects["set"])
    actual_set["elem"] = sorted(actual_set.get("elem", []))
    if actual_set != expected_set:
        raise ValueError("Owned guard bridge set differs")
    if objects["chain"] != {"family": "bridge", "table": name, "name": "host_delivery", "type": "filter", "hook": "input", "prio": -200, "policy": "accept"}:
        raise ValueError("Owned guard INPUT hook/priority differs")
    rule = objects["rule"]
    expected = {"family": "bridge", "table": name, "chain": "host_delivery",
                "comment": "Block host delivery from all Lab02 internal bridges",
                "expr": [{"match": {"op": "==", "left": {"meta": {"key": "ibrname"}}, "right": "@guarded_bridges"}},
                         {"counter": {"packets": 0, "bytes": 0}}, {"drop": None}]}
    for expression in rule.get("expr", []):
        if "counter" in expression:
            counter = expression["counter"]
            if not isinstance(counter, dict) or set(counter) != {"packets", "bytes"} or any(type(v) is not int or v < 0 for v in counter.values()):
                raise ValueError("Owned counter shape differs")
            counter.update(packets=0, bytes=0)
    if rule != expected:
        raise ValueError("Owned guard match/action differs")


def validate(inventory, snapshot, fingerprint, expected_nodes, expect_guard="absent"):
    validate_inventory(inventory)
    if not expected_nodes or not expected_nodes <= set(PLAN) or expect_guard not in {"absent", "present"}:
        raise ValueError("Explicit expected running node set/guard mode required")
    links = snapshot["links"]
    by_name = {item["ifname"]: item for item in links}
    by_index = {item["ifindex"]: item for item in links}
    if len(by_name) != len(links) or len(by_index) != len(links):
        raise ValueError("Duplicate native interface name/index")
    addresses = {item["ifname"]: item.get("addr_info", []) for item in snapshot["addresses"]}
    if len(addresses) != len(snapshot["addresses"]):
        raise ValueError("Duplicate native address inventory")
    if {k: snapshot["program"].get(k) for k in PROG_FIELDS} != fingerprint["program"] or snapshot["program_xlated_sha256"] != fingerprint["program_xlated_sha256"]:
        raise ValueError("Reviewed n0 program or drop/redirect instructions changed")
    if {k: snapshot["map"].get(k) for k in MAP_FIELDS} != fingerprint["map"] or snapshot["program"]["map_ids"] != [snapshot["map"]["id"]]:
        raise ValueError("Reviewed pinned n0p map changed")
    if snapshot["sysctls"] != fingerprint["sysctls"] or snapshot["legacy_modules"]:
        raise ValueError("Host L3/br_netfilter/legacy ebtables state differs")
    owned = table_name(inventory)
    vendors = set(fingerprint["vendor_tables"])
    expected_tables = vendors | ({owned} if expect_guard == "present" else set())
    if set(snapshot["tables"]) != expected_tables:
        raise ValueError("Unexpected bridge table or guard presence; preserve all rules")
    for name, approved in fingerprint["vendor_tables"].items():
        if digest_json(normalized(snapshot["tables"][name])) != approved:
            raise ValueError("Reviewed vendor bridge rules changed; no automatic exception")
    if expect_guard == "present":
        validate_owned_guard(inventory, snapshot["tables"][owned])
    node_ids = [node["node_id"] for node in snapshot["nodes"]]
    if len(set(node_ids)) != len(node_ids) or set(node_ids) != expected_nodes:
        raise ValueError("Running nodes differ: actors must remain stopped unless explicitly enrolled")
    scoped, path_devices, mapping, mapped_ports, observed_macs = set(), set(), {}, {}, set()
    for node in snapshot["nodes"]:
        if node["lab_uuid"] != inventory["lab_uuid"]:
            raise ValueError("QEMU belongs to a different actual lab UUID")
        plan = PLAN[node["node_id"]]
        nics = {nic["netdev"]: nic for nic in node["nics"]}
        if len(nics) != len(node["nics"]) or set(nics) != {"net" + str(i) for i in range(len(plan))}:
            raise ValueError("QEMU NIC/backend set differs")
        for index, (mac, role) in enumerate(plan):
            nic = nics["net" + str(index)]
            if nic["mac"] != mac or mac in observed_macs:
                raise ValueError("QEMU assigned MAC differs or overlaps")
            observed_macs.add(mac)
            tap = by_name[interface_name(nic["tap"])]
            pun = by_index[snapshot["pairs"][tap["ifindex"]]]
            bun = by_name[pun["link"]]
            if tap.get("linkinfo", {}).get("info_kind") != "tun" or tap["linkinfo"].get("info_data", {}).get("type") != "tap" or tap.get("master"):
                raise ValueError("QEMU endpoint is not the actual unmastered TAP")
            if pun.get("master") or pun.get("linkinfo", {}).get("info_kind") != "veth" or bun.get("linkinfo", {}).get("info_kind") != "veth" or bun.get("link") != pun["ifname"]:
                raise ValueError("Native PUN/BUN veth peer binding differs")
            if snapshot["pairs"].get(pun["ifindex"]) != tap["ifindex"]:
                raise ValueError("n0 map is not bidirectional TAP/PUN")
            bridge = "pnet0" if role == "CLOUD0" else inventory["networks"][role]["ifname"]
            if bun.get("master") != bridge:
                raise ValueError("Actual BPF/veth path leads outside its approved segment")
            slave = bun["linkinfo"].get("info_slave_data", {})
            for field in ("hairpin", "proxy_arp", "neigh_suppress", "vlan_tunnel", "isolated", "locked"):
                if slave.get(field) is not False:
                    raise ValueError("Unreviewed BUN bridge-port behavior")
            for device, kind in ((tap, "tap"), (pun, "pun"), (bun, "bun")):
                name = interface_name(device["ifname"])
                if name in path_devices or device.get("xdp") or device.get("link_netnsid") is not None:
                    raise ValueError("Overlapping path/XDP/cross-namespace device")
                path_devices.add(name)
                tc = snapshot["tc"][name]
                expected_ingress = [] if kind == "bun" else fingerprint["tc_ingress"]
                if tc["ingress"] != expected_ingress or tc["egress"] or normalized(tc["qdisc"], ("refcnt",)) != fingerprint["qdiscs"][kind]:
                    raise ValueError("Unreviewed TC filter/qdisc path")
                if role != "CLOUD0":
                    scoped.add(name)
            mapping[tap["ifindex"]] = pun["ifindex"]
            mapping[pun["ifindex"]] = tap["ifindex"]
            mapped_ports.setdefault(bridge, set()).add(bun["ifname"])
    expected_tc = path_devices | {item["ifname"] for item in inventory["networks"].values()}
    if snapshot["pairs"] != mapping or set(snapshot["tc"]) != expected_tc:
        raise ValueError("Unreviewed extra/stale n0 map or TC endpoint")
    for role in ROLES:
        item = inventory["networks"][role]
        bridge = by_name[item["ifname"]]
        if bridge["ifindex"] != item["ifindex"] or bridge.get("linkinfo", {}).get("info_kind") != "bridge" or bridge["linkinfo"].get("info_data", {}).get("vlan_filtering") != 0 or bridge.get("xdp"):
            raise ValueError("Observed guarded bridge/index/VLAN/XDP differs")
        bridge_tc = snapshot["tc"][item["ifname"]]
        if bridge_tc["ingress"] or bridge_tc["egress"]:
            raise ValueError("Unreviewed guarded bridge TC hook")
        members = {link["ifname"] for link in links if link.get("master") == item["ifname"]}
        if members != set(item["ports"]) or members != mapped_ports.get(item["ifname"], set()):
            raise ValueError("Bridge members differ from inventory/observed QEMU paths")
        scoped.add(item["ifname"])
    for name in scoped:
        if name not in addresses or addresses[name]:
            raise ValueError("Internal bridge/TAP/PUN/BUN has a host address, including IPv6 link-local: " + name)
    return {"status": "eve7_preflight_passed_not_applied", "lab_uuid": inventory["lab_uuid"],
            "guard_table": owned, "guard_presence": expect_guard, "running_nodes": sorted(expected_nodes),
            "checked_internal_devices": len(scoped), "checked_qemu_nics": len(observed_macs),
            "program_tag": snapshot["program"]["tag"], "map_id": snapshot["map"]["id"],
            "candidate_sha256": hashlib.sha256(render(inventory).encode()).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fingerprint", type=Path)
    parser.add_argument("--expected-nodes", required=True, help="Explicit comma-separated running node IDs; no automatic actor enrollment")
    parser.add_argument("--expect-guard", choices=("absent", "present"), default="absent")
    parser.add_argument("--candidate", type=Path, help="Exclusive file creation only after successful initial preflight")
    args = parser.parse_args()
    try:
        if sys.platform != "linux" or os.geteuid() != 0:
            raise ValueError("Native EVE7 preflight requires root on the actual Linux EVE host")
        inventory = load_inventory(args.inventory)
        fingerprint = load_fingerprint(args.fingerprint)
        source = Path(__file__).with_name("render_host_guard.py")
        if hashlib.sha256(source.read_bytes()).hexdigest() != fingerprint["guard_source_sha256"]:
            raise ValueError("Original guard renderer bytes changed")
        values = args.expected_nodes.split(",")
        expected = {int(value) for value in values}
        if len(expected) != len(values):
            raise ValueError("Duplicate expected running node ID")
        result = validate(inventory, collect(fingerprint, inventory), fingerprint, expected, args.expect_guard)
        if args.candidate:
            if args.expect_guard != "absent":
                raise ValueError("Existing-guard health mode does not create an initial candidate")
            with args.candidate.open("x", encoding="utf-8") as stream:
                stream.write(render(inventory))
            args.candidate.chmod(0o600)
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print("EVE7 preflight refused: " + str(error) + ". No live networking was changed.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
