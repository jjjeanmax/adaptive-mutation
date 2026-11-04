"""Validate configured Lab02 interfaces and render a credential-free role seed.

This is an image-preparation contract, not observed topology or Source Trust.
Package candidates and live interfaces still need verification on the EVE host.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import uuid

BASE = "/opt/unetlab/addons/qemu/.lab02-base/noble-server-cloudimg-amd64-20261017.img"
COMMON = "/opt/unetlab/addons/qemu/.lab02-golden/common.qcow2"
SOURCE_SHA = "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94"
PROFILE = "lab02-role-packages-network-v1"
NETWORKS = {
    "EXT": "198.18.0.0/24", "DMZ": "10.10.10.0/24",
    "USERS": "10.10.20.0/24", "SERVERS": "10.10.30.0/24",
    "MGMT": "10.10.40.0/24", "SOC": "10.10.50.0/24",
}
ROLES = {
    "attacker": {"number": 1, "hostname": "EXT-ATTACKER", "segments": ["EXT"],
                 "packages": ["nmap", "dnsutils", "netcat-openbsd"],
                 "masked": ["ssh.service", "sshd.service", "ssh.socket"],
                 "serial": True},
    "users": {"number": 2, "hostname": "USERS-QA", "segments": ["USERS"],
              "packages": ["dnsutils", "ldap-utils", "postgresql-client", "smbclient",
                           "wireguard-tools", "python3-requests"],
              "masked": ["ssh.service", "sshd.service", "ssh.socket", "wg-quick@.service"],
              "serial": True},
    "edge": {"number": 3, "hostname": "EDGE", "segments": ["MGMT", "EXT", "DMZ", "USERS", "SERVERS", "SOC"],
             "packages": ["conntrack", "wireguard-tools", "suricata"],
             "masked": ["ssh.socket", "nftables.service", "suricata.service", "wg-quick@.service"],
             "serial": False},
    "dmz": {"number": 4, "hostname": "DMZ", "segments": ["MGMT", "DMZ"],
            "packages": ["apache2", "libapache2-mod-security2", "modsecurity-crs"],
            "masked": ["ssh.socket", "apache2.service"],
            "serial": False},
    "internal": {"number": 5, "hostname": "INTERNAL", "segments": ["MGMT", "SERVERS"],
                 "packages": ["bind9", "slapd", "ldap-utils", "postgresql", "samba",
                              "samba-vfs-modules", "python3-flask", "python3-psycopg2", "python3-ldap3"],
                 "masked": ["ssh.socket", "named.service", "bind9.service", "slapd.service",
                            "postgresql.service", "postgresql@.service",
                            "smbd.service", "nmbd.service", "samba-ad-dc.service"],
                 "serial": False},
    "mtd": {"number": 7, "hostname": "MTD-CONTROLLER", "segments": ["MGMT"],
            "packages": [], "masked": ["ssh.socket"], "serial": False},
}


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON field: {key}")
        result[key] = value
    return result


def load_json(path):
    raw = Path(path).read_text(encoding="utf-8")
    if len(raw.encode("utf-8")) > 65536:
        raise ValueError("Network plan exceeds 64 KiB")
    return json.loads(raw, object_pairs_hook=no_duplicates)


def validate_common(text, checksum):
    fields = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or key in fields:
            raise ValueError("Malformed or duplicate common-image manifest field")
        fields[key] = value
    expected = {"status": "verified_common_offline_image", "profile": "lab02-common-noble-v1",
                "source": BASE, "source_sha256": SOURCE_SHA, "common": COMMON}
    if any(fields.get(key) != value for key, value in expected.items()):
        raise ValueError("Common-image manifest contract differs")
    digest = fields.get("common_sha256", "")
    if not re.fullmatch(r"[a-f0-9]{64}", digest) or checksum.strip() != digest + "  common.qcow2":
        raise ValueError("Common-image checksum records differ")
    return digest


def validate_plan(plan, role):
    if role not in ROLES:
        raise ValueError("Unsupported role")
    if type(plan) is not dict or set(plan) != {"schema_version", "role", "planned_only", "first_mac", "interfaces"}:
        raise ValueError("Unexpected network-plan fields")
    if type(plan["schema_version"]) is not int or plan["schema_version"] != 1:
        raise ValueError("Unsupported network-plan schema")
    if plan["role"] != role or plan["planned_only"] is not True:
        raise ValueError("Plan must name this role and remain explicitly planned")
    expected = ROLES[role]
    interfaces = plan["interfaces"]
    if type(interfaces) is not list or len(interfaces) != len(expected["segments"]):
        raise ValueError("Wrong interface count for this role")
    first_mac = f"52:54:20:02:{expected['number']:02x}:00"
    if plan["first_mac"] != first_mac:
        raise ValueError("Unexpected assigned role first_mac")
    names, addresses, gateways = set(), set(), []
    for index, (interface, segment) in enumerate(zip(interfaces, expected["segments"])):
        if type(interface) is not dict or set(interface) - {"name", "segment", "mac", "address", "default_gateway"}:
            raise ValueError("Unexpected interface fields")
        if not {"name", "segment", "mac", "address"} <= set(interface):
            raise ValueError("Incomplete interface")
        name = interface["name"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,14}", name) or name in names:
            raise ValueError("Interface names must be unique Linux names")
        if name != segment.lower():
            raise ValueError("Interface name must match the reviewed segment name")
        names.add(name)
        if interface["segment"] != segment:
            raise ValueError("Interface order or segment differs from reviewed role")
        mac = f"52:54:20:02:{expected['number']:02x}:{index:02x}"
        if interface["mac"] != mac:
            raise ValueError("Assigned interface MAC must be first_mac plus its actual EVE index")
        if not isinstance(interface["address"], str):
            raise ValueError("IPv4 interfaces must use CIDR strings")
        value = ipaddress.ip_interface(interface["address"])
        network = ipaddress.ip_network(NETWORKS[segment])
        if value.version != 4 or value.network != network or str(value) != interface["address"] or value.ip in (network.network_address, network.broadcast_address):
            raise ValueError("Interface must be a host in the reviewed IPv4 segment")
        if value.ip in addresses:
            raise ValueError("Duplicate configured IPv4 address")
        addresses.add(value.ip)
        gateway = network.network_address + 1
        if role == "edge" and value.ip != gateway:
            raise ValueError("EDGE must own the reviewed segment gateway")
        if role != "edge" and value.ip == gateway:
            raise ValueError("Role address collides with the segment gateway")
        if "default_gateway" in interface:
            if not isinstance(interface["default_gateway"], str):
                raise ValueError("Gateway must be an IPv4 string")
            via = ipaddress.ip_address(interface["default_gateway"])
            if via != gateway or segment == "MGMT" or role in ("edge", "mtd"):
                raise ValueError("Unreviewed default route")
            gateways.append(segment)
    wanted = {"attacker": ["EXT"], "users": ["USERS"], "dmz": ["DMZ"], "internal": ["SERVERS"]}.get(role, [])
    if gateways != wanted:
        raise ValueError("Missing, duplicate or misplaced default route")
    return plan


def read_public_key(text):
    lines = text.splitlines()
    if len(lines) != 1:
        raise ValueError("Expected exactly one bare public SSH key")
    parts = lines[0].split()
    if len(parts) < 2 or not re.fullmatch(r"ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521)", parts[0]):
        raise ValueError("Private keys, authorized_keys options and unknown algorithms are refused")
    if len(text.encode()) > 16384:
        raise ValueError("Public key exceeds 16 KiB")
    decoded = base64.b64decode(parts[1], validate=True)
    if len(decoded) < 32:
        raise ValueError("Truncated public SSH key")
    return " ".join(parts[:2])


def render_seed(plan, role, public_key, instance_id=None):
    validate_plan(plan, role)
    key = read_public_key(public_key)
    profile = ROLES[role]
    identifier = instance_id or f"lab02-{role}-{uuid.uuid4()}"
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", identifier):
        raise ValueError("Unsafe instance identifier")
    userdata = {"hostname": profile["hostname"], "manage_etc_hosts": True, "preserve_hostname": False,
                "disable_root": True, "ssh_pwauth": False, "ssh_deletekeys": True,
                "package_update": False, "package_upgrade": False,
                "users": [{"name": "lab02", "shell": "/bin/bash", "groups": ["adm", "sudo"],
                           "lock_passwd": True, "sudo": ["ALL=(ALL) NOPASSWD:ALL"],
                           "ssh_authorized_keys": [key]}]}
    network = {"version": 2, "renderer": "networkd", "ethernets": {}}
    management = None
    for interface in plan["interfaces"]:
        config = {"match": {"macaddress": interface["mac"]}, "set-name": interface["name"],
                  "addresses": [interface["address"]], "dhcp4": False, "dhcp6": False,
                  "accept-ra": False, "optional": True}
        if "default_gateway" in interface:
            config["routes"] = [{"to": "default", "via": interface["default_gateway"]}]
        network["ethernets"][interface["name"]] = config
        if interface["segment"] == "MGMT":
            management = str(ipaddress.ip_interface(interface["address"]).ip)
    ssh = ("PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n"
           "PubkeyAuthentication yes\nUsePAM yes\nAllowUsers lab02\nAddressFamily inet\n")
    if management:
        ssh += f"ListenAddress {management}\n"
    files = {
        "user-data": "#cloud-config\n" + json.dumps(userdata, indent=2) + "\n",
        "meta-data": json.dumps({"instance-id": identifier, "local-hostname": profile["hostname"]}, indent=2) + "\n",
        "network-config": json.dumps(network, indent=2) + "\n",
        "datasource.cfg": "datasource_list: [NoCloud, None]\n",
        "ssh-auth.conf": ssh,
        "ssh-management.conf": "[Unit]\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nRestart=on-failure\nRestartSec=2\n",
        "role-sysctl.conf": "net.ipv4.ip_forward=0\nnet.ipv6.conf.all.forwarding=0\n",
        "packages.txt": ",".join(profile["packages"]) + ("\n" if profile["packages"] else ""),
        "masked-units.txt": "\n".join(profile["masked"]) + "\n",
        "operator-mode.txt": ("serial" if profile["serial"] else "ssh-management") + "\n",
        "serial-console.conf": "# No serial autologin for this managed role.\n",
        "configuration.json": json.dumps(plan, indent=2) + "\n",
        "identity.json": json.dumps({"instance-id": identifier, "profile": PROFILE, "role": role,
                                    "public_key_sha256": hashlib.sha256(key.encode()).hexdigest()}, indent=2) + "\n",
    }
    if profile["serial"]:
        files["serial-console.conf"] = ("[Service]\nExecStart=\n"
            "ExecStart=-/sbin/agetty --autologin lab02 --noclear --keep-baud 115200,38400,9600 %I $TERM\n")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    common = sub.add_parser("common")
    common.add_argument("manifest"); common.add_argument("checksum")
    prepare = sub.add_parser("prepare")
    prepare.add_argument("role", choices=ROLES); prepare.add_argument("network")
    prepare.add_argument("public_key"); prepare.add_argument("seed_dir")
    args = parser.parse_args()
    if args.command == "common":
        print(validate_common(Path(args.manifest).read_text(), Path(args.checksum).read_text()))
    else:
        plan = validate_plan(load_json(args.network), args.role)
        rendered = render_seed(plan, args.role, Path(args.public_key).read_text())
        destination = Path(args.seed_dir)
        destination.mkdir(mode=0o700, exist_ok=False)
        for name, content in rendered.items():
            with (destination / name).open("x", encoding="utf-8") as stream:
                stream.write(content)
            (destination / name).chmod(0o600)
        print(f"Seed prepared for {args.role}; configured interfaces require live verification.")


if __name__ == "__main__":
    main()
