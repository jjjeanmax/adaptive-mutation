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
import subprocess
import uuid

BASE = "/opt/unetlab/addons/qemu/.lab02-base/noble-server-cloudimg-amd64-20261017.img"
COMMON = "/opt/unetlab/addons/qemu/.lab02-golden/common.qcow2"
SOURCE_SHA = "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94"
PROFILE = "lab02-role-packages-network-v3"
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


def capture_root_layout(image):
    """Read the pinned Noble image layout without changing its blocks."""
    probes = {
        "roots": "inspect-get-roots", "mountpoints": "mountpoints",
        "partition_table": "part-get-parttype /dev/sda",
        "disk_bytes": "blockdev-getsize64 /dev/sda", "sector_bytes": "blockdev-getss /dev/sda",
        "filesystem": "vfs-type /dev/sda1", "partitions": "part-list /dev/sda",
        "statvfs": "statvfs /",
    }
    commands = "\n".join(f"echo __LAB02_{name}__\n{command}" for name, command in probes.items()) + "\n"
    result = subprocess.run(["guestfish", "--ro", "--format=qcow2", "-a", str(image), "-i"],
                            input=commands, text=True, capture_output=True, check=True)
    sections, current = {}, None
    for line in result.stdout.splitlines():
        match = re.fullmatch(r"__LAB02_([a-z_]+)__", line)
        if match:
            current = match[1]
            if current not in probes or current in sections:
                raise ValueError("Unexpected guestfish layout section")
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
        elif line.strip():
            raise ValueError("Unexpected guestfish layout preamble")
    if set(sections) != set(probes):
        raise ValueError("Incomplete guestfish layout probe")
    scalar = lambda name: "\n".join(sections[name]).strip()
    partition_text = scalar("partitions")
    pattern = (r"\[\d+\] = \{\s*part_num: (\d+)\s+part_start: (\d+)\s+"
               r"part_end: (\d+)\s+part_size: (\d+)\s*\}")
    matches = list(re.finditer(pattern, partition_text))
    if not matches or re.sub(pattern, "", partition_text).strip():
        raise ValueError("Unexpected guestfish partition output")
    partitions = [dict(zip(("part_num", "part_start", "part_end", "part_size"), map(int, item.groups())))
                  for item in matches]
    vfs = {}
    for line in sections["statvfs"]:
        match = re.fullmatch(r"([a-z]+): (\d+)", line)
        if not match or match[1] in vfs:
            raise ValueError("Unexpected guestfish filesystem-capacity output")
        vfs[match[1]] = int(match[2])
    return {"roots": sections["roots"], "mountpoints": dict(line.split(": ", 1) for line in sections["mountpoints"]),
            "partition_table": scalar("partition_table"), "disk_bytes": int(scalar("disk_bytes")),
            "sector_bytes": int(scalar("sector_bytes")), "filesystem": scalar("filesystem"),
            "partitions": partitions, "statvfs": vfs}


def plan_root_growth(layout):
    """Fail closed for any layout other than the reviewed pinned Noble disk."""
    if (layout.get("roots") != ["/dev/sda1"] or layout.get("mountpoints", {}).get("/dev/sda1") != "/"
            or layout.get("partition_table") != "gpt" or layout.get("filesystem") != "ext4"
            or layout.get("disk_bytes") != 12 * 1024**3 or layout.get("sector_bytes") != 512):
        raise ValueError("Root growth requires the reviewed 12 GiB Noble GPT/ext4 layout")
    parts = layout.get("partitions", [])
    if [part.get("part_num") for part in parts] != [14, 15, 16, 1]:
        raise ValueError("Unexpected partition order; root must be physically last")
    previous_end = 0
    for part in parts:
        values = [part.get(key) for key in ("part_start", "part_end", "part_size")]
        if (any(type(value) is not int for value in values) or values[0] <= previous_end
                or values[1] < values[0] or values[2] != values[1] - values[0] + 1
                or values[0] % 512 or (values[1] + 1) % 512):
            raise ValueError("Overlapping, unaligned or malformed partitions")
        previous_end = values[1]
    root = parts[-1]
    if root["part_start"] != 1074790400:
        raise ValueError("Root partition start differs from the pinned source")
    # Leave a full MiB for the backup GPT instead of assuming a GPT entry count.
    end_sector = (layout["disk_bytes"] - 1024**2) // 512 - 1
    end_byte = (end_sector + 1) * 512 - 1
    if root["part_end"] > end_byte:
        raise ValueError("Refusing to shrink a root partition")
    vfs = layout.get("statvfs", {})
    if any(type(vfs.get(key)) is not int or vfs[key] <= 0 for key in ("frsize", "blocks")):
        raise ValueError("Missing measured filesystem capacity")
    filesystem_bytes = vfs["frsize"] * vfs["blocks"]
    if filesystem_bytes > root["part_size"]:
        raise ValueError("Filesystem exceeds its measured partition")
    return {"end_sector": end_sector, "needs_growth": root["part_end"] < end_byte,
            "root_partition_bytes": root["part_size"], "root_filesystem_bytes": filesystem_bytes,
            "target_partition_bytes": end_byte - root["part_start"] + 1}


def verify_root_growth(before, after):
    wanted, observed = plan_root_growth(before), plan_root_growth(after)
    if (observed["needs_growth"] or before["partitions"][:-1] != after["partitions"][:-1]
            or observed["root_partition_bytes"] != wanted["target_partition_bytes"]
            or observed["root_filesystem_bytes"] < 10 * 1024**3
            or observed["root_partition_bytes"] - observed["root_filesystem_bytes"] > 512 * 1024**2):
        raise ValueError("Offline partition/filesystem expansion is incomplete or changed boot partitions")
    return observed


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


def managed_ssh_dependency_repair_script():
    """Remove the one inherited Requires link that conflicts with a masked socket."""
    return '''import json
import os
from pathlib import Path
import stat


def repair(root):
    root = Path(root)
    for name in ("etc", "etc/systemd", "etc/systemd/system",
                 "etc/systemd/system/ssh.service.requires", "etc/lab02"):
        directory = root / name
        if not directory.is_dir() or directory.is_symlink():
            raise ValueError("Unexpected directory in managed SSH dependency path")
    dependency = root / "etc/systemd/system/ssh.service.requires/ssh.socket"
    socket_mask = root / "etc/systemd/system/ssh.socket"
    expected = "/usr/lib/systemd/system/ssh.socket"
    if not dependency.is_symlink() or os.readlink(dependency) != expected:
        raise ValueError("Refusing to remove an unknown managed SSH dependency")
    if not socket_mask.is_symlink() or os.readlink(socket_mask) != "/dev/null":
        raise ValueError("Managed SSH socket must remain masked")
    vendor = root / expected.lstrip("/")
    if not vendor.is_file() or vendor.is_symlink():
        raise ValueError("Expected native SSH socket unit is absent")
    metadata = dependency.lstat()
    mask_metadata = socket_mask.lstat()
    record = {
        "status": "removed_inherited_ssh_service_requires_masked_socket",
        "dependency": "/etc/systemd/system/ssh.service.requires/ssh.socket",
        "original_target": expected,
        "original_lstat": {"mode": oct(stat.S_IMODE(metadata.st_mode)),
                           "uid": metadata.st_uid, "gid": metadata.st_gid,
                           "mtime_ns": metadata.st_mtime_ns},
        "socket_mask": "/etc/systemd/system/ssh.socket",
        "socket_mask_target": "/dev/null",
        "scope": "Only the known inherited Requires symlink; native unit and socket mask retained",
    }
    with (root / "etc/lab02/ssh-socket-dependency-repair.json").open("x", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2)
        stream.write("\\n")
    dependency.unlink()
    if dependency.exists() or dependency.is_symlink():
        raise ValueError("Inherited SSH dependency still exists")
    after_mask = socket_mask.lstat()
    stable = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_gid, item.st_mtime_ns)
    if stable(after_mask) != stable(mask_metadata) or os.readlink(socket_mask) != "/dev/null":
        raise ValueError("SSH socket mask changed unexpectedly")
    return record


if __name__ == "__main__":
    print(json.dumps(repair(Path("/"))))
'''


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
    else:
        files["managed-ssh-dependency-fix.py"] = managed_ssh_dependency_repair_script()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    common = sub.add_parser("common")
    common.add_argument("manifest"); common.add_argument("checksum")
    prepare = sub.add_parser("prepare")
    prepare.add_argument("role", choices=ROLES); prepare.add_argument("network")
    prepare.add_argument("public_key"); prepare.add_argument("seed_dir")
    layout = sub.add_parser("root-layout")
    layout.add_argument("image"); layout.add_argument("output")
    growth = sub.add_parser("root-plan")
    growth.add_argument("layout")
    verify = sub.add_parser("root-verify")
    verify.add_argument("before"); verify.add_argument("after")
    args = parser.parse_args()
    if args.command == "common":
        print(validate_common(Path(args.manifest).read_text(), Path(args.checksum).read_text()))
    elif args.command == "root-layout":
        measured = capture_root_layout(args.image)
        plan_root_growth(measured)
        with Path(args.output).open("x", encoding="utf-8") as stream:
            json.dump(measured, stream, indent=2)
            stream.write("\n")
    elif args.command == "root-plan":
        print(plan_root_growth(load_json(args.layout))["end_sector"])
    elif args.command == "root-verify":
        print(json.dumps(verify_root_growth(load_json(args.before), load_json(args.after))))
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
