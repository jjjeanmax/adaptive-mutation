"""Exactly two approved diagnostic frames on EDGE; never estimator input."""
import argparse
import json
from pathlib import Path
import re
import socket
import struct
import subprocess
import time


def checksum(data):
    if len(data) % 2:data += b"\0"
    value = sum(struct.unpack("!" + "H" * (len(data) // 2), data))
    while value >> 16:value = (value & 0xffff) + (value >> 16)
    return (~value) & 0xffff


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=("arp-positive-dmz", "arp-negative-eve", "icmp-negative-windows"), required=True)
    parser.add_argument("--bridge-mac")
    args = parser.parse_args()
    if socket.gethostname() != "EDGE" or Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "0":
        raise ValueError("Only the verified non-forwarding EDGE guest may run these controls")
    positive = args.mode == "arp-positive-dmz"
    mac = "52:54:20:02:03:02" if positive else "52:54:20:02:03:01"
    source = "10.10.10.1" if positive else "198.18.0.1"
    target = "10.10.10.10" if positive else "192.168.125.10"
    links = json.loads(subprocess.check_output(["ip", "-j", "link", "show"], text=True))
    matched = [entry for entry in links if entry.get("address") == mac]
    if len(matched) != 1:raise ValueError("Expected assigned EDGE MAC not uniquely present")
    interface = matched[0]["ifname"]
    addresses = json.loads(subprocess.check_output(["ip", "-j", "address", "show", "dev", interface], text=True))
    if not any(value.get("family") == "inet" and value.get("local") == source for entry in addresses for value in entry.get("addr_info", [])):
        raise ValueError("Expected EDGE source address missing")
    srcmac = bytes.fromhex(mac.replace(":", ""))
    link = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    link.bind((interface, 0));link.settimeout(.2)
    sent = []
    try:
        for sequence in (1, 2):
            if args.mode == "icmp-negative-windows":
                target = "192.168.125.1"
                if not args.bridge_mac or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", args.bridge_mac) or int(args.bridge_mac[:2], 16) & 1:
                    raise ValueError("Actual unicast EXT bridge MAC is required")
                destination = bytes.fromhex(args.bridge_mac.replace(":", ""))
                icmp = struct.pack("!BBHHH", 8, 0, 0, 0xb202, sequence) + b"LAB02-GUARD-CONTROL"
                icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
                ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0xb202, 0, 64, 1, 0,
                                 socket.inet_aton(source), socket.inet_aton(target))
                ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
                frame = destination + srcmac + b"\x08\x00" + ip + icmp
            else:
                arp = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + srcmac + socket.inet_aton(source) + b"\0" * 6 + socket.inet_aton(target)
                frame = b"\xff" * 6 + srcmac + b"\x08\x06" + arp
            frame = frame.ljust(60, b"\0")
            count = link.send(frame)
            if count != len(frame):raise ValueError("Incomplete diagnostic frame send")
            sent.append(count);time.sleep(.1)
        replies = []
        until = time.monotonic() + 1.5
        while time.monotonic() < until:
            try:frame = link.recv(2048)
            except socket.timeout:continue
            if len(frame) >= 42 and frame[12:14] == b"\x08\x06" and struct.unpack("!H", frame[20:22])[0] == 2:
                if socket.inet_ntoa(frame[28:32]) == target and socket.inet_ntoa(frame[38:42]) == source:
                    replies.append(frame[22:28].hex(":"))
        print(json.dumps({"mode": args.mode, "interface": interface, "source_mac": mac,
                          "source_ip": source, "target_ip": target, "sent_frames": len(sent),
                          "sent_bytes": sent, "arp_reply_macs": replies, "icmp_identifier": "0xb202" if args.mode.startswith("icmp") else None}))
    finally:link.close()


if __name__ == "__main__":main()
