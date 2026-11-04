"""Restore one enrolled guest table at boot; never replace an existing policy."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

NFT = "/usr/sbin/nft"
IP = "/usr/sbin/ip"
CONFIG = Path("/etc/lab02/guest-boundary")
HELPER = Path("/usr/local/libexec/lab02-guest-boundary.py")
EDGE_SERVICES_BATCH_SHA256 = "de0b6bbb8da43d384bbebf8cd347a84da9925b697c2c3723892d2b5672ea76dd"
ROLE_NAMES = {"soc": "SOC-LAB02", "edge": "EDGE", "dmz": "DMZ", "internal": "INTERNAL", "mtd": "MTD-CONTROLLER"}
SOC_BINDINGS = (("ens3", "50:00:00:01:00:00", "192.168.125.20/24"),
                ("ens4", "50:00:00:01:00:01", "10.10.40.20/24"),
                ("ens5", "50:00:00:01:00:02", "10.10.50.10/24"))
BINDINGS = {
    "soc": SOC_BINDINGS,
    "edge": tuple((name, f"52:54:20:02:03:0{i}", address) for i, (name, address) in enumerate((
        ("mgmt", "10.10.40.1/24"), ("ext", "198.18.0.1/24"), ("dmz", "10.10.10.1/24"),
        ("users", "10.10.20.1/24"), ("servers", "10.10.30.1/24"), ("soc", "10.10.50.1/24")))),
    "dmz": (("mgmt", "52:54:20:02:04:00", "10.10.40.4/24"), ("dmz", "52:54:20:02:04:01", "10.10.10.10/24")),
    "internal": (("mgmt", "52:54:20:02:05:00", "10.10.40.5/24"), ("servers", "52:54:20:02:05:01", "10.10.30.10/24")),
    "mtd": (("mgmt", "52:54:20:02:07:00", "10.10.40.7/24"),),
}
OWNERS = {"soc": "lab02-guest-boundary-v2-static-management", "edge": "lab02-guest-boundary-v2-static-management",
          "dmz": "lab02-managed-boundary-v1", "internal": "lab02-managed-boundary-v1", "mtd": "lab02-managed-boundary-v1"}


class Refused(ValueError):
    """Fixed public refusal code; preserve all existing state for review."""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def json_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def load_json(raw):
    def members(pairs):
        value = {}
        for key, item in pairs:
            if key in value:raise Refused("duplicate_json_member")
            value[key] = item
        return value
    def constant(_):raise Refused("nonfinite_json_number")
    return json.loads(raw, object_pairs_hook=members, parse_constant=constant)


def secure_file(path, maximum=1048576):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Refused("canonical_absolute_file_required")
    for item in (path, *path.parents):
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused("root_owned_unwritable_path_required")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 0 < info.st_size <= maximum:
        raise Refused("bounded_single_link_regular_file_required")
    return path.read_bytes()


def table_name(role):
    if not isinstance(role, str) or role not in ROLE_NAMES:raise Refused("unsupported_guest_role")
    return f"lab02_{role}_filter"


def table_set(value):
    if not isinstance(value, dict) or set(value) != {"nftables"} or not isinstance(value["nftables"], list):
        raise Refused("unsupported_table_inventory")
    tables = []
    for entry in value["nftables"]:
        if not isinstance(entry, dict):raise Refused("unsupported_table_inventory")
        if set(entry) == {"metainfo"}:continue
        if set(entry) != {"table"} or not isinstance(entry["table"], dict):
            raise Refused("unsupported_table_inventory")
        item = entry["table"]
        if (set(item) - {"family", "name", "handle", "comment"} or
                not all(isinstance(item.get(k), str) for k in ("family", "name")) or
                "comment" in item and not isinstance(item["comment"], str) or
                "handle" in item and (type(item["handle"]) is not int or item["handle"] < 0)):
            raise Refused("unsupported_table_inventory")
        tables.append((item["family"], item["name"]))
    if len(tables) != len(set(tables)):raise Refused("duplicate_table_inventory")
    return tables


def normalized_table(value, role):
    """Ignore only object handles, metainfo and actual anonymous counter totals.

    Unknown object/field/refcount shapes are refused. Semantically significant
    bytes fields in expressions such as quotas are retained in the fingerprint.
    """
    name = table_name(role)
    if not isinstance(value, dict) or set(value) != {"nftables"} or not isinstance(value["nftables"], list):
        raise Refused("unsupported_owned_table")
    keys = {"table": {"family", "name", "comment"},
            "chain": {"family", "table", "name", "type", "hook", "prio", "policy"},
            "rule": {"family", "table", "chain", "expr", "comment"}}
    records, chains = [], []
    tables = 0
    def expressions(item):
        if isinstance(item, list):return [expressions(v) for v in item]
        if not isinstance(item, dict):return item
        if set(item) == {"counter"}:
            counter = item["counter"]
            if (not isinstance(counter, dict) or set(counter) != {"packets", "bytes"} or
                    any(type(v) is not int or v < 0 for v in counter.values())):
                raise Refused("unreviewed_counter_shape")
            return {"counter": {}}
        return {k: expressions(v) for k, v in item.items()}
    for entry in value["nftables"]:
        if not isinstance(entry, dict) or len(entry) != 1:raise Refused("unsupported_owned_object")
        kind, raw = next(iter(entry.items()))
        if kind == "metainfo":continue
        if kind not in keys or not isinstance(raw, dict) or set(raw) - (keys[kind] | {"handle"}):
            raise Refused("unsupported_owned_object_or_refcount")
        if "handle" in raw and (type(raw["handle"]) is not int or raw["handle"] < 0):
            raise Refused("invalid_owned_object_handle")
        item = {k: v for k, v in raw.items() if k != "handle"}
        if item.get("family") != "inet":raise Refused("owned_family_mismatch")
        if kind == "table":
            tables += 1
            if item != {"family": "inet", "name": name, "comment": OWNERS[role]}:
                raise Refused("owned_table_identity_mismatch")
        else:
            if item.get("table") != name:raise Refused("owned_table_identity_mismatch")
            if kind == "chain":
                chain = item.get("name")
                if not isinstance(chain, str) or type(item.get("prio")) is not int or item != {"family": "inet", "table": name, "name": chain, "type": "filter",
                            "hook": chain, "prio": 0, "policy": "drop"} or chain not in {"input", "output", "forward"}:
                    raise Refused("unreviewed_base_chain")
                chains.append(chain)
            elif not isinstance(item.get("chain"), str) or item["chain"] not in {"input", "output", "forward"} or not isinstance(item.get("expr"), list):
                raise Refused("unreviewed_rule_shape")
        records.append({kind: expressions(item)})
    if tables != 1 or sorted(chains) != ["forward", "input", "output"]:
        raise Refused("owned_object_set_mismatch")
    return {"nftables": records}


def fingerprint(value, role):
    return digest(json_bytes(normalized_table(value, role)))


def validate_batch(raw, role):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= 1048576 or b"\r" in raw or b"\x00" in raw:
        raise Refused("unsupported_batch_bytes")
    try:text = raw.decode("ascii")
    except UnicodeError:raise Refused("unsupported_batch_bytes") from None
    name = table_name(role)
    created, chains = 0, []
    for line in text.splitlines():
        if not line or line.startswith("#"):continue
        if line == f'create table inet {name} {{ comment "{OWNERS[role]}"; }}':
            created += 1
            continue
        match = re.fullmatch(r"add chain inet " + name + r" (input|output|forward) \{ type filter hook \1 priority 0; policy drop; \}", line)
        if match:
            chains.append(match[1])
            continue
        match = re.fullmatch(r"add rule inet " + name + r" (input|output|forward) ([A-Za-z0-9_\-.:,{} =!\"/]+)", line)
        if not match:raise Refused("batch_must_only_create_owned_objects")
        if any(token in match[2].split() for token in ("include", "flush", "delete", "replace", "destroy", "jump", "goto")):
            raise Refused("unreviewed_batch_operation")
    if created != 1 or sorted(chains) != ["forward", "input", "output"]:
        raise Refused("batch_owned_object_set_mismatch")


def expected_forwarding(role, routing_profile, batch_sha):
    if routing_profile == "nonrouting-v1":return {"ipv4": "0", "ipv6": "0"}
    if role == "edge" and routing_profile == "edge-services-routing-v1" and batch_sha == EDGE_SERVICES_BATCH_SHA256:
        return {"ipv4": "1", "ipv6": "0"}
    raise Refused("unreviewed_routing_profile_or_batch")


def canonical_routes(role, routes, *, full):
    names = {name for name, _, _ in BINDINGS[role]}
    allowed = {"dst", "gateway", "dev", "protocol", "prefsrc", "scope", "flags", "metric", "type", "table"}
    if not isinstance(routes, list):raise Refused("unreviewed_route_shape_or_refcount")
    for route in routes:
        if (not isinstance(route, dict) or set(route) - allowed or not isinstance(route.get("dev"), str) or route["dev"] not in names or
                not isinstance(route.get("dst"), str) or route.get("flags", []) != [] or
                any(key in route and not isinstance(route[key], str) for key in ("gateway", "protocol", "prefsrc", "scope")) or
                route.get("protocol") not in (None, "kernel", "boot", "static") or
                "metric" in route and (type(route["metric"]) is not int or route["metric"] < 0) or
                "type" in route and route["type"] != "unicast" or
                "table" in route and route["table"] not in ("main", 254)):
            raise Refused("unreviewed_route_shape_or_refcount")
    routes = sorted(routes, key=lambda x: json_bytes(x))
    if full:
        networks = {str(ipaddress.ip_interface(address).network): name for name, _, address in BINDINGS[role]}
        default = {"soc": ("ens3", "192.168.125.2"), "dmz": ("dmz", "10.10.10.1"),
                   "internal": ("servers", "10.10.30.1")}.get(role)
        defaults = [(x.get("dev"), x.get("gateway")) for x in routes if x.get("dst") == "default"]
        if defaults != ([] if default is None else [default]):raise Refused("unreviewed_default_route")
        connected = [route for route in routes if route.get("dst") != "default"]
        if (len(connected) != len(networks) or any(route.get("gateway") or
                networks.get(route.get("dst")) != route.get("dev") for route in connected) or
                {r["dst"] for r in connected} != set(networks)):
            raise Refused("unreviewed_connected_route")
    return routes


def normalized_network(role, snapshot, *, early=False, approved=None, forwarding=None):
    forwarding = {"ipv4": "0", "ipv6": "0"} if forwarding is None else forwarding
    if snapshot.get("forwarding") != forwarding:
        raise Refused("forwarding_differs_from_explicit_profile")
    wanted = {name: (mac, address) for name, mac, address in BINDINGS[role]}
    links, addresses, routes = (snapshot.get(k) for k in ("links", "addresses", "routes"))
    if not all(isinstance(v, list) and all(isinstance(x, dict) for x in v) for v in (links, addresses, routes)):
        raise Refused("unsupported_network_inventory")
    names = [x.get("ifname") for x in links]
    if any(not isinstance(name, str) for name in names) or len(names) != len(set(names)) or set(names) != {"lo", *wanted}:
        raise Refused("guest_interface_set_mismatch")
    if sorted(x.get("ifname", "") for x in addresses) != sorted(names):
        raise Refused("guest_address_inventory_mismatch")
    loopback = next(x for x in addresses if x["ifname"] == "lo").get("addr_info", [])
    if (not isinstance(loopback, list) or
            [f'{a.get("local")}/{a.get("prefixlen")}' for a in loopback if a.get("family") == "inet"] != ["127.0.0.1/8"] or
            any(a.get("family") not in {"inet", "inet6"} or a.get("family") == "inet6" and
                (a.get("local"), a.get("prefixlen")) != ("::1", 128) for a in loopback)):
        raise Refused("unreviewed_loopback_address")
    result = []
    for name, (mac, expected) in sorted(wanted.items()):
        link = next(x for x in links if x["ifname"] == name)
        if (link.get("address", "").lower() != mac or link.get("master") or
                link.get("linkinfo", {}).get("info_kind") is not None or
                type(link.get("mtu")) is not int or not 576 <= link["mtu"] <= 9216):
            raise Refused("guest_link_identity_mismatch")
        records = next(x for x in addresses if x["ifname"] == name).get("addr_info", [])
        if not isinstance(records, list):raise Refused("guest_address_inventory_mismatch")
        ipv4 = []
        for address in records:
            if address.get("family") == "inet":ipv4.append(f'{address.get("local")}/{address.get("prefixlen")}')
            elif address.get("family") != "inet6" or address.get("scope") != "link" or not ipaddress.ip_address(address.get("local", "")).is_link_local:
                raise Refused("unexpected_guest_address")
        if ipv4 != [expected] and not (early and ipv4 == []):raise Refused("guest_ipv4_mismatch")
        result.append({"name": name, "mac": mac, "mtu": link["mtu"], "ipv4": [expected]})
    routes = canonical_routes(role, routes, full=approved is None)
    if approved is not None:
        if result != approved.get("interfaces"):raise Refused("enrolled_link_inventory_changed")
        expected_routes = approved.get("routes")
        if routes != expected_routes and not (early and all(x in expected_routes for x in routes)):
            raise Refused("enrolled_routes_changed")
    return {"interfaces": result, "routes": routes}


def validate_profile(profile):
    fields = {"schema_version", "role", "table", "batch_sha256", "kernel_fingerprint", "identity", "network", "confirmation_sha256", "routing_profile"}
    if not isinstance(profile, dict) or set(profile) != fields or type(profile["schema_version"]) is not int or profile["schema_version"] != 1:
        raise Refused("unsupported_enrollment_schema")
    role = profile["role"]
    if not isinstance(role, str) or role not in ROLE_NAMES or profile["table"] != table_name(role):raise Refused("unsupported_enrolled_role_or_table")
    for field in ("batch_sha256", "kernel_fingerprint", "confirmation_sha256"):
        if not isinstance(profile[field], str) or not re.fullmatch(r"[0-9a-f]{64}", profile[field]):
            raise Refused("invalid_enrolled_digest")
    expected_forwarding(role, profile["routing_profile"], profile["batch_sha256"])
    identity = profile["identity"]
    if (not isinstance(identity, dict) or set(identity) != {"hostname", "machine_id"} or identity["hostname"] != ROLE_NAMES[role] or
            not isinstance(identity["machine_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", identity["machine_id"]) or set(identity["machine_id"]) == {"0"}):
        raise Refused("invalid_enrolled_guest_identity")
    network = profile["network"]
    if not isinstance(network, dict) or set(network) != {"interfaces", "routes"} or not isinstance(network["routes"], list):
        raise Refused("invalid_enrolled_network")
    expected = [{"name": n, "mac": m, "mtu": 1500, "ipv4": [a]} for n, m, a in sorted(BINDINGS[role])]
    if network["interfaces"] != expected:raise Refused("unsupported_enrolled_nic_or_mtu_assignment")
    if canonical_routes(role, network["routes"], full=True) != network["routes"]:
        raise Refused("enrolled_routes_must_be_canonical")
    return role


class Runtime:
    def command(self, argv, *, timeout=20):
        return subprocess.run(argv, check=True, capture_output=True, text=True, timeout=timeout).stdout

    def tables(self):return table_set(load_json(self.command([NFT, "-j", "list", "tables"])))
    def table(self, name):return load_json(self.command([NFT, "-j", "list", "table", "inet", name]))
    def identity(self):
        return {"hostname": Path("/etc/hostname").read_text().strip(), "machine_id": Path("/etc/machine-id").read_text().strip()}
    def network(self, *, deadline=None):
        def read(argv):
            remaining = 20 if deadline is None else deadline - time.monotonic()
            if remaining <= 0:raise Refused("network_snapshot_deadline")
            return load_json(self.command(argv, timeout=20 if deadline is None else min(2, remaining)))
        return {"links": read([IP, "-j", "-d", "link", "show"]),
                "addresses": read([IP, "-j", "address", "show"]),
                "routes": read([IP, "-j", "-4", "route", "show", "table", "main"]),
                "forwarding": {"ipv4": Path("/proc/sys/net/ipv4/ip_forward").read_text().strip(),
                               "ipv6": Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip()}}


def wait_for_addresses(profile, runtime, *, seconds=30, clock=time.monotonic, sleeper=time.sleep):
    if type(seconds) not in (int, float) or not 0 < seconds <= 30:raise Refused("invalid_readiness_deadline")
    role = profile["role"]
    forwarding = expected_forwarding(role, profile["routing_profile"], profile["batch_sha256"])
    deadline = clock() + seconds
    while clock() < deadline:
        snapshot = runtime.network(deadline=deadline)
        # Only absent approved addresses/routes may wait. Every other mismatch
        # is rejected before the exact-readiness check and never sleeps/retries.
        normalized_network(role, snapshot, early=True, approved=profile["network"], forwarding=forwarding)
        try:
            normalized_network(role, snapshot, approved=profile["network"], forwarding=forwarding)
            return
        except Refused as error:
            if str(error) not in {"guest_ipv4_mismatch", "enrolled_routes_changed"}:raise
        remaining = deadline - clock()
        if remaining > 0:sleeper(min(.25, remaining))
    raise Refused("approved_addresses_not_ready_before_deadline")


def ensure_boundary(profile, batch, runtime, phase, batch_path=CONFIG / "policy.nft",
                    *, wait_seconds=30, clock=time.monotonic, sleeper=time.sleep):
    role = validate_profile(profile)
    if phase not in {"load", "verify"}:raise Refused("unsupported_boot_phase")
    if digest(batch) != profile["batch_sha256"]:raise Refused("enrolled_batch_changed")
    validate_batch(batch, role)
    if runtime.identity() != profile["identity"]:raise Refused("wrong_guest_identity")
    forwarding = expected_forwarding(role, profile["routing_profile"], profile["batch_sha256"])
    if phase == "load":normalized_network(role, runtime.network(), early=True, approved=profile["network"], forwarding=forwarding)
    expected = [("inet", profile["table"])]
    present = runtime.tables()
    if present not in ([], expected):raise Refused("unknown_existing_table_set")
    created = False
    if not present:
        if phase != "load":raise Refused("owned_table_missing_after_network")
        runtime.command([NFT, "--check", "--file", str(batch_path)])
        if runtime.tables():raise Refused("table_set_changed_before_create")
        runtime.command([NFT, "--file", str(batch_path)])
        created = True
    if runtime.tables() != expected:raise Refused("unexpected_table_set_after_load")
    if fingerprint(runtime.table(profile["table"]), role) != profile["kernel_fingerprint"]:
        raise Refused("enrolled_kernel_policy_changed")
    if phase == "verify":
        wait_for_addresses(profile, runtime, seconds=wait_seconds, clock=clock, sleeper=sleeper)
        if runtime.tables() != expected or fingerprint(runtime.table(profile["table"]), role) != profile["kernel_fingerprint"]:
            raise Refused("kernel_policy_changed_during_address_wait")
    else:normalized_network(role, runtime.network(), early=True, approved=profile["network"], forwarding=forwarding)
    return {"kind": "guest_boundary_control_not_observation", "role": role, "phase": phase,
            "status": "created_and_verified" if created else "existing_verified_without_rule_changes",
            "kernel_fingerprint": profile["kernel_fingerprint"], "routing_profile": profile["routing_profile"], "forwarding_changed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("load", "verify"))
    args = parser.parse_args()
    if sys.platform != "linux" or os.geteuid() != 0:raise SystemExit("Run only as root in the enrolled Linux guest")
    import fcntl
    try:
        profile = load_json(secure_file(CONFIG / "enrollment.json"))
        validate_profile(profile)
        batch = secure_file(CONFIG / "policy.nft")
        if digest(secure_file(CONFIG / "confirmation.json", 32768)) != profile.get("confirmation_sha256"):
            raise Refused("enrolled_confirmation_changed")
        lock = Path("/run/lab02-guest-boundary/operation.lock")
        if lock.parent.resolve(strict=True) != lock.parent or lock.parent.is_symlink() or lock.parent.stat().st_uid != 0 or lock.parent.stat().st_mode & 0o077:
            raise Refused("private_runtime_directory_required")
        descriptor = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "r+") as handle:
            info = os.fstat(handle.fileno())
            if info.st_nlink != 1 or info.st_uid != 0 or info.st_mode & 0o077 or info.st_size:
                raise Refused("unexpected_runtime_lock")
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(ensure_boundary(profile, batch, Runtime(), args.phase)))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(json.dumps({"kind": "guest_boundary_control_not_observation", "status": "refused",
                          "reason": str(error) if isinstance(error, Refused) else type(error).__name__,
                          "recovery": "keep_rules_for_console_review"}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":raise SystemExit(main())
