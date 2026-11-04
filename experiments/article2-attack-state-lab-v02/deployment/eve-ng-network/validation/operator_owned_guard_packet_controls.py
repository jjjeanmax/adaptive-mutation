"""Six-frame operator host-boundary controls with tightly filtered captures.

No secrets are written; the operator key stays on Windows. No guest policy,
route or forwarding change is made. Run only after owned guard preflight PASS.
"""
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import time

import paramiko

DIRECTORY = "/root/lab02-host-guard-review-20261104T152910Z"
TABLE = "lab02_host_948715806c4a417bbd0bef8751df3ce3"


def connect(pins, address, **kwargs):
    client = paramiko.SSHClient();client.load_host_keys(pins)
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(address, username=kwargs.pop("username"), look_for_keys=False, allow_agent=False,
                   timeout=10, auth_timeout=10, banner_timeout=10, **kwargs)
    return client


def run(client, argv, payload=None):
    incoming, output, error = client.exec_command(shlex.join(argv), timeout=30)
    if payload is not None:incoming.write(payload);incoming.channel.shutdown_write()
    stdout, stderr = output.read().decode(), error.read().decode()
    code = output.channel.recv_exit_status()
    if code:raise RuntimeError(json.dumps({"argv": argv, "code": code, "stderr": stderr, "stdout": stdout}))
    return stdout


def counter(host):
    value = json.loads(run(host, ["nft", "-j", "list", "table", "bridge", TABLE]))
    counters = [expression["counter"] for item in value["nftables"] if "rule" in item for expression in item["rule"]["expr"] if "counter" in expression]
    if len(counters) != 1:raise ValueError("Expected exactly one owned guard counter")
    return counters[0]


def capture(host, interface, output, expression, limit):
    _, stdout, stderr = host.exec_command(shlex.join(["timeout", "--signal=INT", "5", "tcpdump", "-p", "-nn", "-U",
        "-i", interface, "-s", "128", "-c", str(limit), "-w", output, expression]), timeout=15)
    stderr.channel.settimeout(3)
    lines = []
    while True:
        line = stderr.readline();lines.append(line)
        if "listening on" in line:break
        if not line:raise ValueError("Capture did not reach listening state: " + "".join(lines))
    return stdout, stderr, lines


def finish_capture(record):
    stdout, stderr, lines = record
    output = stdout.read().decode();lines.append(stderr.read().decode());code = stdout.channel.recv_exit_status()
    if code not in (0, 124):raise ValueError("Capture failed: " + "".join(lines))
    return {"returncode": code, "stderr": "".join(lines), "stdout": output}


def packets(raw):
    if len(raw) < 24:raise ValueError("Truncated capture header")
    endian = "<" if raw[:4] == b"\xd4\xc3\xb2\xa1" else ">" if raw[:4] == b"\xa1\xb2\xc3\xd4" else None
    if endian is None or struct.unpack(endian + "I", raw[20:24])[0] != 1:raise ValueError("Expected classic Ethernet PCAP")
    offset, observed = 24, []
    while offset < len(raw):
        if offset + 16 > len(raw):raise ValueError("Truncated capture record")
        _, _, count, _ = struct.unpack(endian + "IIII", raw[offset:offset+16]);offset += 16
        frame = raw[offset:offset+count];offset += count
        if len(frame) != count or count > 128:raise ValueError("Unexpected capture size")
        item = {"source_mac": frame[6:12].hex(":"), "destination_mac": frame[:6].hex(":"), "captured_bytes": count}
        if frame[12:14] == b"\x08\x06":
            item.update(kind="arp", opcode=struct.unpack("!H", frame[20:22])[0],
                        source_ip=".".join(str(x) for x in frame[28:32]), target_ip=".".join(str(x) for x in frame[38:42]))
        elif frame[12:14] == b"\x08\x00":
            ihl = (frame[14] & 15) * 4
            item.update(kind="ipv4", source_ip=".".join(str(x) for x in frame[26:30]), target_ip=".".join(str(x) for x in frame[30:34]))
            if frame[23] == 1:item.update(icmp_type=frame[14+ihl], icmp_identifier=hex(struct.unpack("!H", frame[18+ihl:20+ihl])[0]))
        observed.append(item)
    return observed


def main():
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    local = Path(__file__).parent
    remote = DIRECTORY + "/packet-controls-" + stamp
    report = {"kind": "operator_host_boundary_diagnostics_not_model_input", "controls": [], "packets_authorized": 6,
              "limitations": "Point-in-time ARP/IPv4 controls on current EVE7 path; no IPv6/VLAN traffic proof, production isolation, or estimator accuracy result."}
    host = soc = edge = None
    try:
        host = connect(r"F:\Recherche\EVE-NG\bootstrap\known_hosts", "192.168.125.10", username="root", password=os.environ["LAB02_EVE_ROOT_PASSWORD"])
        preflight = ["python3", DIRECTORY + "/eve7_preflight.py", DIRECTORY + "/inventory.json", DIRECTORY + "/eve7-reviewed-boot-20261104.json",
                     "--expected-nodes", "1,2,3,4,5", "--expect-guard", "present"]
        report["preflight"] = json.loads(run(host, preflight))
        with host.open_sftp() as sftp:sftp.mkdir(remote, mode=0o700)
        key = paramiko.Ed25519Key.from_private_key_file(r"C:\Users\prizrak\.ssh\lab02-eve-management")
        soc = connect(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts", "192.168.125.20", username="lab02", pkey=key)
        channel = soc.get_transport().open_channel("direct-tcpip", ("10.10.40.1", 22), ("192.168.125.1", 0))
        edge = connect(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts", "10.10.40.1", username="lab02", pkey=key, sock=channel)
        bridge = json.loads(run(host, ["ip", "-j", "link", "show", "dev", "vnet00100000002"]))[0]
        report["actual_ext_bridge_mac"] = bridge["address"]
        probe = (local / "operator_boundary_probe.py").read_text(encoding="utf-8")
        cases = [
            ("arp-positive-dmz", "bun001000000302", "arp and ether host 52:54:20:02:03:02 and (host 10.10.10.1 or host 10.10.10.10)", 4),
            ("arp-negative-eve", "bun001000000301", "arp and ether host 52:54:20:02:03:01 and (host 198.18.0.1 or host 192.168.125.10)", 4),
            ("icmp-negative-windows", "bun001000000301", "icmp and src host 198.18.0.1 and dst host 192.168.125.1 and icmp[4:2] = 0xb202", 2),
        ]
        for mode, interface, expression, limit in cases:
            item = {"mode": mode, "capture_interface": interface, "filter": expression, "counter_before": counter(host)}
            before_file = remote + "/" + mode + ".pcap"
            active = capture(host, interface, before_file, expression, limit)
            uplink = capture(host, "pnet0", remote + "/pnet0-icmp-negative.pcap", expression, 1) if mode.startswith("icmp") else None
            argv = ["sudo", "-n", "python3", "-", "--mode", mode]
            if mode.startswith("icmp"):argv += ["--bridge-mac", bridge["address"]]
            item["guest_probe"] = json.loads(run(edge, argv, probe))
            item["capture_process"] = finish_capture(active)
            if uplink:item["uplink_capture_process"] = finish_capture(uplink)
            item["counter_after"] = counter(host)
            item["counter_packet_delta"] = item["counter_after"]["packets"] - item["counter_before"]["packets"]
            paths = [before_file] + ([remote + "/pnet0-icmp-negative.pcap"] if uplink else [])
            with host.open_sftp() as sftp:
                for filename in paths:
                    with sftp.open(filename, "rb") as stream:raw = stream.read(65537)
                    if len(raw) > 65536:raise ValueError("Bounded diagnostic capture exceeded limit")
                    name = stamp + "-" + Path(filename).name
                    with (local / name).open("xb") as stream:stream.write(raw)
                    item["uplink_packets" if "pnet0-" in filename else "ingress_packets"] = packets(raw)
                    item.setdefault("capture_sha256", {})[name] = hashlib.sha256(raw).hexdigest()
            if item["guest_probe"]["sent_frames"] != 2:raise ValueError("Probe did not emit exactly two frames")
            if mode == "arp-positive-dmz":
                if len(item["guest_probe"]["arp_reply_macs"]) < 1 or not any(p.get("opcode") == 2 and p["source_mac"] == "52:54:20:02:04:01" for p in item["ingress_packets"]):
                    raise ValueError("Positive L2/ARP control failed")
            else:
                if len(item["ingress_packets"]) != 2 or item["counter_packet_delta"] < 2 or item["guest_probe"]["arp_reply_macs"]:
                    raise ValueError("Negative control not established by capture/counter/reply")
                if mode.startswith("icmp") and item["uplink_packets"]:raise ValueError("Probe escaped on pnet0")
            item["status"] = "passed";report["controls"].append(item)
        report["postflight"] = json.loads(run(host, preflight))
        report["status"] = "passed_six_scoped_frames_current_host_boundary"
    except Exception as error:
        report["status"] = "failed_or_incomplete_do_not_boot_actors";report["error"] = str(error)
    finally:
        for connection in (edge, soc, host):
            if connection is not None:connection.close()
        report["recorded_at_utc"] = datetime.now(timezone.utc).isoformat()
        path = local / ("host-guard-packet-controls-" + stamp + ".json")
        with path.open("x", encoding="utf-8") as stream:json.dump(report, stream, indent=2);stream.write("\n")
        print(json.dumps({"report": str(path), "status": report["status"], "controls_passed": len(report["controls"]), "error": report.get("error")}))
    if report["status"].startswith("failed"):raise SystemExit(2)


if __name__ == "__main__":main()
