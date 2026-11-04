"""Render a management-only or first-service firewall for one measured guest.

Rendering never applies rules. Runtime checks require the intended guest's
actual interface/MAC/address/route inventory; an accepted source plan is not
proof of a live network boundary.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys

VERSION = "lab02-managed-boundary-v1"
ROLES = ("dmz", "internal", "mtd")
POLICIES = ("bootstrap", "services-candidate")
SOC = "10.10.40.20"
BINDINGS = {
    "dmz": {"mgmt": {"name": "mgmt", "mac": "52:54:20:02:04:00", "address": "10.10.40.4/24"},
            "dmz": {"name": "dmz", "mac": "52:54:20:02:04:01", "address": "10.10.10.10/24"}},
    "internal": {"mgmt": {"name": "mgmt", "mac": "52:54:20:02:05:00", "address": "10.10.40.5/24"},
                 "servers": {"name": "servers", "mac": "52:54:20:02:05:01", "address": "10.10.30.10/24"}},
    "mtd": {"mgmt": {"name": "mgmt", "mac": "52:54:20:02:07:00", "address": "10.10.40.7/24"}},
}


def bindings(role):
    if role not in ROLES:
        raise ValueError("Unknown managed role")
    # Keep the guest helper self-contained; a source test compares this reviewed
    # contract with the image seed. Every use still checks actual runtime state.
    return {name: dict(item) for name, item in BINDINGS[role].items()}


def managed_address(role):
    return str(ipaddress.ip_interface(bindings(role)["mgmt"]["address"]).ip)


def flows(role):
    # Initiating direction only. All returned tuples are interface/address/port
    # scoped; there is no general established/related accept.
    if role == "dmz":
        return [
            ("input", "dmz", "198.18.0.0/24", "10.10.10.10", "tcp", 443),
            ("input", "dmz", "10.10.20.0/24", "10.10.10.10", "tcp", 443),
            ("output", "dmz", "10.10.10.10", "10.10.30.10", "tcp", 8443),
        ]
    if role == "internal":
        return [
            ("input", "servers", "10.10.10.10", "10.10.30.10", "tcp", 8443),
            ("input", "servers", "10.10.20.0/24", "10.10.30.10", "udp", 53),
            ("input", "servers", "10.10.20.0/24", "10.10.30.10", "tcp", 53),
        ]
    if role == "mtd":
        return []
    raise ValueError("Unknown managed role")


def render(role, policy="bootstrap"):
    role_bindings = bindings(role)
    if policy not in POLICIES:
        raise ValueError("Unknown managed policy")
    table = f"lab02_{role}_filter"
    own_mgmt = managed_address(role)
    lines = [f"# {VERSION}; {role}; {policy}; initial atomic apply only.",
             f'create table inet {table} {{ comment "{VERSION}"; }}']
    for chain in ("input", "output", "forward"):
        lines.append(f"add chain inet {table} {chain} {{ type filter hook {chain} priority 0; policy drop; }}")
    def add(chain, expression):
        lines.append(f"add rule inet {table} {chain} {expression}")
    for chain, direction in (("input", "iifname"), ("output", "oifname")):
        add(chain, f'{direction} "lo" accept')
        add(chain, 'meta nfproto != ipv4 counter drop')
        add(chain, 'ct state invalid counter drop')
    add("forward", 'counter drop')
    add("input", f'iifname "mgmt" ip saddr {SOC} ip daddr {own_mgmt} tcp dport 22 ct state {{ new, established }} counter accept')
    add("output", f'oifname "mgmt" ip saddr {own_mgmt} ip daddr {SOC} tcp sport 22 ct state established counter accept')
    if policy == "services-candidate":
        for direction, interface, source, destination, protocol, port in flows(role):
            incoming = direction == "input"
            add(direction, f'{"iifname" if incoming else "oifname"} "{interface}" ip saddr {source} ip daddr {destination} {protocol} dport {port} ct state {{ new, established }} counter accept')
            reverse = "output" if incoming else "input"
            add(reverse, f'{"oifname" if incoming else "iifname"} "{interface}" ip saddr {destination} ip daddr {source} {protocol} sport {port} ct state established counter accept')
        # Only related IPv4 error messages on the routed data NIC. Link-local
        # IPv6 may exist in inventory but has no off-loopback accept rule.
        for name, item in role_bindings.items():
            if name == "mgmt":
                continue
            own = ipaddress.ip_interface(item["address"])
            gateway = own.network.network_address + 1
            add("input", f'iifname "{name}" ip saddr {gateway} ip daddr {own.ip} ip protocol icmp icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} ct state related counter accept')
    add("input", 'counter drop')
    add("output", 'counter drop')
    return "\n".join(lines) + "\n"


def validate_inventory(role, links, addresses, routes, forwarding):
    wanted = bindings(role)
    if forwarding != {"ipv4": "0", "ipv6": "0"}:
        raise ValueError("Managed guests must have both forwarding sysctls disabled")
    if not isinstance(links, list) or not isinstance(addresses, list) or not isinstance(routes, list):
        raise ValueError("Expected actual iproute2 JSON arrays")
    present = {item.get("ifname"): item for item in links if item.get("ifname") != "lo"}
    if len(present) != len(links) - sum(item.get("ifname") == "lo" for item in links) or set(present) != set(wanted):
        raise ValueError("Unexpected guest NIC set; reject extra bridges/tunnels/VLANs")
    if sorted(item.get("ifname", "") for item in addresses) != sorted(item.get("ifname", "") for item in links):
        raise ValueError("Address and link inventories differ")
    for name, item in wanted.items():
        link = present[name]
        if link.get("address", "").lower() != item["mac"] or link.get("master") or link.get("linkinfo", {}).get("info_kind") in {"bridge", "vlan", "vxlan", "wireguard", "tun", "vrf"}:
            raise ValueError("Guest interface MAC/master/kind differs from the reviewed seed")
        actual = [value for record in addresses if record.get("ifname") == name for value in record.get("addr_info", [])]
        if [f'{a["local"]}/{a["prefixlen"]}' for a in actual if a.get("family") == "inet"] != [item["address"]]:
            raise ValueError("Guest IPv4 addresses differ; do not widen rules to compensate")
        for value in actual:
            if value.get("family") == "inet6" and not (value.get("scope") == "link" and ipaddress.ip_address(value["local"]).is_link_local):
                raise ValueError("Unexpected routable IPv6 address")
    expected_routes = {str(ipaddress.ip_interface(item["address"]).network): name for name, item in wanted.items()}
    defaults = [route for route in routes if route.get("dst") == "default"]
    expected_default = None if role == "mtd" else {"gateway": "10.10.10.1" if role == "dmz" else "10.10.30.1", "dev": "dmz" if role == "dmz" else "servers"}
    actual_defaults = [{"gateway": r.get("gateway"), "dev": r.get("dev")} for r in defaults]
    if actual_defaults != ([] if expected_default is None else [expected_default]):
        raise ValueError("Unexpected default route")
    actual_routes = [route for route in routes if route.get("dst") != "default"]
    if len(actual_routes) != len(expected_routes) or any(route.get("gateway") or expected_routes.get(route.get("dst")) != route.get("dev") for route in actual_routes):
        raise ValueError("Unexpected routed path")


def ssh_transport(role, value):
    parts = value.split()
    if len(parts) != 4 or parts[0] != SOC or parts[2] != managed_address(role) or parts[3] != "22":
        raise ValueError("Current SSH transport must be pinned SOC -> this guest MGMT:22")
    if not re.fullmatch(r"[0-9]{1,5}", parts[1]) or not 1 <= int(parts[1]) <= 65535:
        raise ValueError("Invalid SSH client port")
    return tuple(parts)


def runtime_snapshot():
    if sys.platform != "linux":
        raise ValueError("Runtime checks execute only inside the intended Linux guest")
    def command(arguments):
        return json.loads(subprocess.run(arguments, check=True, capture_output=True, text=True, timeout=15).stdout)
    return (command(["ip", "-j", "-d", "link", "show"]), command(["ip", "-j", "address", "show"]),
            command(["ip", "-j", "-4", "route", "show", "table", "main"]),
            {"ipv4": Path("/proc/sys/net/ipv4/ip_forward").read_text().strip(),
             "ipv6": Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip()})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=ROLES)
    parser.add_argument("--policy", choices=POLICIES, default="bootstrap")
    parser.add_argument("--check-runtime", action="store_true")
    args = parser.parse_args()
    if args.check_runtime:
        validate_inventory(args.role, *runtime_snapshot())
    print(render(args.role, args.policy), end="")


if __name__ == "__main__":
    main()
