"""Render initial Lab02 guest firewall batches; never apply network changes.

SOC MAC/interface bindings are recorded observations; its static uplink address
is an explicit migration assignment. EDGE bindings come from the assigned
role seed. All assignments require live verification. Run --check-runtime only inside
the intended guest. A successful render is not proof of nft syntax or isolation.
"""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
from pathlib import Path
import subprocess
import sys

VERSION = "lab02-guest-boundary-v2-static-management"
SOC_IP = "192.168.125.20"
OPERATOR_IP = "192.168.125.1"
MGMT_SOC = "10.10.40.20"
SSH_TARGETS = ("10.10.40.1", "10.10.40.4", "10.10.40.5", "10.10.40.7")
SOC_BINDINGS = {
    "cloud": {"name": "ens3", "mac": "50:00:00:01:00:00", "address": SOC_IP + "/24"},
    "mgmt": {"name": "ens4", "mac": "50:00:00:01:00:01", "address": MGMT_SOC + "/24"},
    "soc": {"name": "ens5", "mac": "50:00:00:01:00:02", "address": "10.10.50.10/24"},
}
POLICIES = ("bootstrap", "services-candidate", "internal-dnat-demo-candidate")


def edge_bindings():
    """Reuse the role seed's strict validator, including MAC/index assignments."""
    role_dir = Path(__file__).resolve().parents[2] / "eve-ng"
    spec = importlib.util.spec_from_file_location("lab02_role_config", role_dir / "role_image_config.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    plan = module.validate_plan(module.load_json(role_dir / "role-profiles/edge.network.json"), "edge")
    return {entry["name"]: entry for entry in plan["interfaces"]}


def ipv4(value):
    address = ipaddress.ip_address(value)
    if address.version != 4 or str(address) != value or address.is_unspecified or address.is_multicast or address.is_loopback or address == ipaddress.ip_address("255.255.255.255"):
        raise ValueError("Service endpoints must be explicit unicast IPv4 addresses")
    return value


def service_endpoints(dhcp_server, dns_servers, ntp_servers):
    if dhcp_server is not None:
        dhcp_server = ipv4(dhcp_server)
        if ipaddress.ip_address(dhcp_server) not in ipaddress.ip_network("192.168.125.0/24") or dhcp_server in ("192.168.125.0", "192.168.125.255", SOC_IP, OPERATOR_IP):
            raise ValueError("DHCP server must be the observed Cloud0 lease server")
    dns_servers = tuple(ipv4(value) for value in dns_servers)
    ntp_servers = tuple(ipv4(value) for value in ntp_servers)
    if len(dns_servers) > 4 or len(ntp_servers) > 4 or len(set(dns_servers)) != len(dns_servers) or len(set(ntp_servers)) != len(ntp_servers):
        raise ValueError("Supply at most four distinct observed endpoints per service")
    for value in dns_servers + ntp_servers:
        address = ipaddress.ip_address(value)
        if address in ipaddress.ip_network("10.10.0.0/16") or address in ipaddress.ip_network("198.18.0.0/15"):
            raise ValueError("Cloud0 DNS/NTP exception must not target the lab data plane")
    return dhcp_server, dns_servers, ntp_servers


def make_table(name):
    return [f'# {VERSION}; initial apply only; inspect and run nft --check first.',
            f'create table inet {name} {{ comment "{VERSION}"; }}']


def chain(lines, table, name, hook, priority=0):
    lines.append(f'add chain inet {table} {name} {{ type filter hook {hook} priority {priority}; policy drop; }}')


def rule(lines, table, chain_name, expression):
    lines.append(f'add rule inet {table} {chain_name} {expression}')


def common_ingress(lines, table, chain_name, bindings, routed_interfaces=()):
    rule(lines, table, chain_name, 'iifname "lo" accept')
    rule(lines, table, chain_name, 'meta nfproto != ipv4 counter drop')
    rule(lines, table, chain_name, 'ct state invalid counter drop')
    for binding in bindings.values():
        # An uplink carries routed replies whose source is outside its connected
        # subnet. Exact service/state tuples below still bound these packets.
        if binding["name"] in routed_interfaces:
            continue
        network = ipaddress.ip_interface(binding["address"]).network
        rule(lines, table, chain_name, f'iifname "{binding["name"]}" ip saddr != {network} counter drop')


def render_soc(dhcp_server, dns_servers=(), ntp_servers=()):
    dhcp_server, dns_servers, ntp_servers = service_endpoints(dhcp_server, dns_servers, ntp_servers)
    table = "lab02_soc_filter"
    lines = make_table(table)
    for name in ("input", "forward", "output"):
        chain(lines, table, name, name)
    common_ingress(lines, table, "input", SOC_BINDINGS, routed_interfaces=("ens3",))
    # DHCP is a management exception only. A lease change must not silently
    # expand the SSH listener/firewall destination to an unreviewed address.
    if dhcp_server is not None:
        rule(lines, table, "input", f'iifname "ens3" ip saddr {dhcp_server} ip daddr {{ {SOC_IP}, 255.255.255.255 }} udp sport 67 udp dport 68 counter accept')
    rule(lines, table, "input", f'iifname "ens3" ip saddr {OPERATOR_IP} ip daddr {SOC_IP} tcp dport 22 ct state {{ new, established }} counter accept')
    rule(lines, table, "output", 'oifname "lo" accept')
    rule(lines, table, "output", 'meta nfproto != ipv4 counter drop')
    rule(lines, table, "output", 'ct state invalid counter drop')
    if dhcp_server is not None:
        rule(lines, table, "output", f'oifname "ens3" ip saddr {{ 0.0.0.0, {SOC_IP} }} ip daddr {{ {dhcp_server}, 255.255.255.255 }} udp sport 68 udp dport 67 counter accept')
    rule(lines, table, "output", f'oifname "ens3" ip saddr {SOC_IP} ip daddr {OPERATOR_IP} tcp sport 22 ct state established counter accept')
    for target in SSH_TARGETS:
        rule(lines, table, "output", f'oifname "ens4" ip saddr {MGMT_SOC} ip daddr {target} tcp dport 22 ct state {{ new, established }} counter accept')
        rule(lines, table, "input", f'iifname "ens4" ip saddr {target} ip daddr {MGMT_SOC} tcp sport 22 ct state established counter accept')
    for protocol, servers, port in (("udp", dns_servers, 53), ("tcp", dns_servers, 53), ("udp", ntp_servers, 123)):
        for server in servers:
            rule(lines, table, "output", f'oifname "ens3" ip saddr {SOC_IP} ip daddr {server} {protocol} dport {port} ct state {{ new, established }} counter accept')
            rule(lines, table, "input", f'iifname "ens3" ip saddr {server} ip daddr {SOC_IP} {protocol} sport {port} ct state established counter accept')
    for interface, destination, sources in (("ens3", SOC_IP, "192.168.125.0/24"), ("ens4", MGMT_SOC, "10.10.40.0/24")):
        rule(lines, table, "input", f'iifname "{interface}" ip saddr {sources} ip daddr {destination} ip protocol icmp icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} ct state related counter accept')
    for name in ("input", "forward", "output"):
        rule(lines, table, name, 'counter drop')
    return "\n".join(lines) + "\n"


def service_flows():
    # One entry represents a permitted initiating direction. Return packets are
    # stateful, scoped to the reverse interface/address/service tuple below.
    return [
        ("ext", "dmz", "198.18.0.0/24", "10.10.10.10", "tcp", 443),
        ("users", "dmz", "10.10.20.0/24", "10.10.10.10", "tcp", 443),
        ("dmz", "servers", "10.10.10.10", "10.10.30.10", "tcp", 8443),
        ("users", "servers", "10.10.20.0/24", "10.10.30.10", "udp", 53),
        ("users", "servers", "10.10.20.0/24", "10.10.30.10", "tcp", 53),
    ]


def render_edge(policy="bootstrap"):
    if policy not in POLICIES:
        raise ValueError("Unknown EDGE policy")
    bindings = edge_bindings()
    table = "lab02_edge_filter"
    lines = make_table(table)
    lines.insert(1, f'# Selected policy: {policy}. Forwarding stays a separate disabled sysctl.')
    for name in ("input", "forward", "output"):
        chain(lines, table, name, name)
    common_ingress(lines, table, "input", bindings)
    rule(lines, table, "input", f'iifname "mgmt" ip saddr {MGMT_SOC} ip daddr 10.10.40.1 tcp dport 22 ct state {{ new, established }} counter accept')
    rule(lines, table, "output", 'oifname "lo" accept')
    rule(lines, table, "output", 'meta nfproto != ipv4 counter drop')
    rule(lines, table, "output", 'ct state invalid counter drop')
    rule(lines, table, "output", f'oifname "mgmt" ip saddr 10.10.40.1 ip daddr {MGMT_SOC} tcp sport 22 ct state established counter accept')
    rule(lines, table, "forward", 'meta nfproto != ipv4 counter drop')
    rule(lines, table, "forward", 'ct state invalid counter drop')
    for binding in bindings.values():
        network = ipaddress.ip_interface(binding["address"]).network
        rule(lines, table, "forward", f'iifname "{binding["name"]}" ip saddr != {network} counter drop')
    # No IPv4/IPv6 forwarding involving MGMT or SOC-NET, even for an existing
    # conntrack entry. This precedes all candidate service accept rules.
    rule(lines, table, "forward", 'iifname { "mgmt", "soc" } counter drop')
    rule(lines, table, "forward", 'oifname { "mgmt", "soc" } counter drop')
    if policy != "bootstrap":
        for incoming, outgoing, source, destination, protocol, port in service_flows():
            rule(lines, table, "forward", f'iifname "{incoming}" oifname "{outgoing}" ip saddr {source} ip daddr {destination} {protocol} dport {port} ct state {{ new, established }} counter accept')
            rule(lines, table, "forward", f'iifname "{outgoing}" oifname "{incoming}" ip saddr {destination} ip daddr {source} {protocol} sport {port} ct state established counter accept')
        # Related IPv4 errors only; no general ICMP reachability/scanning path.
        for name in ("ext", "dmz", "users", "servers"):
            network = ipaddress.ip_interface(bindings[name]["address"]).network
            address = ipaddress.ip_interface(bindings[name]["address"]).ip
            rule(lines, table, "output", f'oifname "{name}" ip saddr {address} ip daddr {network} ip protocol icmp icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} ct state related counter accept')
    for name in ("input", "forward", "output"):
        rule(lines, table, name, 'counter drop')
    if policy == "internal-dnat-demo-candidate":
        lines.extend([
            f'create table ip lab02_edge_dnat {{ comment "{VERSION}: internal EXT-to-DMZ demo only"; }}',
            'add chain ip lab02_edge_dnat prerouting { type nat hook prerouting priority -100; policy accept; }',
            'add rule ip lab02_edge_dnat prerouting iifname "ext" ip saddr 198.18.0.0/24 ip daddr 198.18.0.1 tcp dport 443 counter dnat to 10.10.10.10:443',
        ])
    return "\n".join(lines) + "\n"


def validate_runtime(bindings, links, addresses, routes, tables, forwarding):
    """Pure readiness check, also used by fixture tests; does not change state."""
    if forwarding != {"ipv4": "0", "ipv6": "0"}:
        raise ValueError("Initial apply requires IPv4/IPv6 forwarding disabled")
    if not isinstance(tables, dict) or set(tables) != {"nftables"} or not isinstance(tables["nftables"], list):
        raise ValueError("Unexpected nft table inventory")
    if any(not isinstance(item, dict) or set(item) != {"metainfo"} for item in tables["nftables"]):
        raise ValueError("Existing or unknown nft tables require separate review; nothing will be replaced")
    expected = {binding["name"]: binding for binding in bindings.values()}
    present = {item["ifname"]: item for item in links if item.get("ifname") != "lo"}
    if set(present) != set(expected):
        raise ValueError("Guest NIC set differs, including possible bridge/tunnel/VLAN interfaces")
    for name, binding in expected.items():
        link = present[name]
        if link.get("address", "").lower() != binding["mac"] or link.get("master") or link.get("linkinfo", {}).get("info_kind") in ("bridge", "vlan", "vxlan", "wireguard", "tun", "vrf"):
            raise ValueError("Guest MAC, master or NIC kind differs")
        records = [item for item in addresses if item.get("ifname") == name]
        actual = [f'{addr["local"]}/{addr["prefixlen"]}' for record in records for addr in record.get("addr_info", []) if addr.get("family") == "inet"]
        if actual != [binding["address"]]:
            raise ValueError("Guest IPv4 address differs; do not broaden the firewall to compensate")
    cloud = bindings.get("cloud")
    defaults = [route for route in routes if route.get("dst") == "default"]
    expected_defaults = [{"gateway": "192.168.125.2", "dev": "ens3"}] if cloud else []
    actual_defaults = [{"gateway": entry.get("gateway"), "dev": entry.get("dev")} for entry in defaults]
    if actual_defaults != expected_defaults:
        raise ValueError("Unexpected default route; EDGE must have no external uplink")
    permitted_networks = {str(ipaddress.ip_interface(binding["address"]).network) for binding in bindings.values()}
    for route in routes:
        expected_gateway_route = {
            "dev": "ens3", "protocol": "dhcp", "prefsrc": SOC_IP, "scope": "link"
        }
        observed_soc_gateway_host_route = (
            cloud is not None
            and route.get("dst") in ("192.168.125.2", "192.168.125.2/32")
            and all(route.get(key) == value for key, value in expected_gateway_route.items())
            and set(route) <= set(expected_gateway_route) | {"dst", "flags"}
            and route.get("flags", []) == []
        )
        if observed_soc_gateway_host_route:
            continue
        if route.get("dst") != "default" and (route.get("dst") not in permitted_networks or route.get("gateway") or route.get("dev") not in expected):
            raise ValueError("Unexpected IPv4 route requires review")


def check_runtime(bindings):
    if sys.platform != "linux":
        raise ValueError("Runtime check runs only inside the intended Linux guest")
    def read(command):
        return json.loads(subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15).stdout)
    forwarding = {"ipv4": Path("/proc/sys/net/ipv4/ip_forward").read_text().strip(),
                  "ipv6": Path("/proc/sys/net/ipv6/conf/all/forwarding").read_text().strip()}
    validate_runtime(bindings, read(["ip", "-j", "-d", "link", "show"]),
                     read(["ip", "-j", "address", "show"]), read(["ip", "-j", "-4", "route", "show", "table", "main"]),
                     read(["nft", "-j", "list", "tables"]), forwarding)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="role", required=True)
    soc = sub.add_parser("soc")
    uplink = soc.add_mutually_exclusive_group(required=True)
    uplink.add_argument("--dhcp-server", help="Observed Cloud0 lease server, only for a deliberately DHCP-configured uplink")
    uplink.add_argument("--static-uplink", action="store_true", help="Static management address; no DHCP rules are emitted")
    dns = soc.add_mutually_exclusive_group(required=True)
    dns.add_argument("--dns-server", action="append")
    dns.add_argument("--freeze-dns", action="store_true", help="Explicitly leave Cloud0 DNS blocked")
    ntp = soc.add_mutually_exclusive_group(required=True)
    ntp.add_argument("--ntp-server", action="append")
    ntp.add_argument("--freeze-ntp", action="store_true", help="Explicitly leave Cloud0 NTP blocked")
    edge = sub.add_parser("edge")
    edge.add_argument("--policy", choices=POLICIES, default="bootstrap")
    for command in (soc, edge):
        command.add_argument("--check-runtime", action="store_true")
    args = parser.parse_args()
    try:
        bindings = SOC_BINDINGS if args.role == "soc" else edge_bindings()
        result = render_soc(args.dhcp_server, args.dns_server or (), args.ntp_server or ()) if args.role == "soc" else render_edge(args.policy)
        if args.check_runtime:
            check_runtime(bindings)
        sys.stdout.write(result)
    except (ValueError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
        print(f"Refused: {exc}. No network changes were applied.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
