"""Recover existing ARP capture; send only the two remaining approved ICMP frames.

The initial capture reader kept a three-second SSH channel timeout while the
negative capture ran for five seconds. Its source and partial report remain
unchanged. This recovery resets that read timeout and never repeats ARP sends.
"""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path

import paramiko


def main():
    local = Path(__file__).parent
    spec = importlib.util.spec_from_file_location("original_controls", local / "operator_owned_guard_packet_controls.py")
    base = importlib.util.module_from_spec(spec);spec.loader.exec_module(base)
    original_path = local / "host-guard-packet-controls-20261104T155903Z.json"
    original = json.loads(original_path.read_text(encoding="utf-8"))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    report = {"kind": "operator_host_boundary_diagnostics_not_model_input", "controls": [original["controls"][0]],
              "initial_partial_report": original_path.name,
              "initial_capture_reader_issue": "Three-second SSH read timeout expired before five-second negative capture; no ARP frames are resent.",
              "limitations": original["limitations"] + " Negative ARP guest stdout was not retained after reader failure; recovered wire capture and exact counter delta provide that control's evidence."}
    host = soc = edge = None
    try:
        host = base.connect(r"F:\Recherche\EVE-NG\bootstrap\known_hosts", "192.168.125.10", username="root", password=os.environ["LAB02_EVE_ROOT_PASSWORD"])
        preflight = ["python3", base.DIRECTORY + "/eve7_preflight.py", base.DIRECTORY + "/inventory.json", base.DIRECTORY + "/eve7-reviewed-boot-20261104.json",
                     "--expected-nodes", "1,2,3,4,5", "--expect-guard", "present"]
        report["preflight"] = json.loads(base.run(host, preflight))
        negative_path = local / "20261104T155903Z-arp-negative-eve.pcap"
        observed = base.packets(negative_path.read_bytes())
        current = base.counter(host);prior = original["controls"][0]["counter_after"]
        if len(observed) != 2 or any(p.get("opcode") != 1 or p.get("target_ip") != "192.168.125.10" for p in observed) or current["packets"] - prior["packets"] != 2:
            raise ValueError("Recovered negative ARP capture/counter is not conclusive")
        report["controls"].append({"mode": "arp-negative-eve", "status": "passed_recovered_wire_capture_and_counter",
            "ingress_packets": observed, "counter_baseline_after_previous_control": prior,
            "counter_after_recovery": current, "counter_packet_delta": 2, "guest_stdout_retained": False,
            "capture_sha256": {negative_path.name: hashlib.sha256(negative_path.read_bytes()).hexdigest()}})
        key = paramiko.Ed25519Key.from_private_key_file(r"C:\Users\prizrak\.ssh\lab02-eve-management")
        soc = base.connect(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts", "192.168.125.20", username="lab02", pkey=key)
        channel = soc.get_transport().open_channel("direct-tcpip", ("10.10.40.1", 22), ("192.168.125.1", 0))
        edge = base.connect(r"F:\Recherche\EVE-NG\bootstrap\lab02-known-hosts", "10.10.40.1", username="lab02", pkey=key, sock=channel)
        bridge = json.loads(base.run(host, ["ip", "-j", "link", "show", "dev", "vnet00100000002"]))[0]
        expression = "icmp and src host 198.18.0.1 and dst host 192.168.125.1 and icmp[4:2] = 0xb202"
        remote = base.DIRECTORY + "/packet-controls-" + stamp
        with host.open_sftp() as sftp:sftp.mkdir(remote, mode=0o700)
        item = {"mode": "icmp-negative-windows", "filter": expression, "actual_ext_bridge_mac": bridge["address"], "counter_before": base.counter(host)}
        incoming = base.capture(host, "bun001000000301", remote + "/icmp-ingress.pcap", expression, 2)
        outgoing = base.capture(host, "pnet0", remote + "/icmp-pnet0.pcap", expression, 1)
        incoming[1].channel.settimeout(15);outgoing[1].channel.settimeout(15)
        script = (local / "operator_boundary_probe.py").read_text(encoding="utf-8")
        item["guest_probe"] = json.loads(base.run(edge, ["sudo", "-n", "python3", "-", "--mode", "icmp-negative-windows", "--bridge-mac", bridge["address"]], script))
        item["ingress_capture_process"] = base.finish_capture(incoming)
        item["uplink_capture_process"] = base.finish_capture(outgoing)
        item["counter_after"] = base.counter(host)
        item["counter_packet_delta"] = item["counter_after"]["packets"] - item["counter_before"]["packets"]
        for role, name in (("ingress", "icmp-ingress.pcap"), ("uplink", "icmp-pnet0.pcap")):
            with host.open_sftp() as sftp:
                with sftp.open(remote + "/" + name, "rb") as stream:raw = stream.read(65537)
            if len(raw) > 65536:raise ValueError("Capture exceeds diagnostic bound")
            path = local / (stamp + "-" + name)
            with path.open("xb") as stream:stream.write(raw)
            item[role + "_packets"] = base.packets(raw)
            item.setdefault("capture_sha256", {})[path.name] = hashlib.sha256(raw).hexdigest()
        if item["guest_probe"]["sent_frames"] != 2 or len(item["ingress_packets"]) != 2 or item["uplink_packets"] or item["counter_packet_delta"] != 2:
            raise ValueError("ICMP ingress/zero-uplink/counter control failed")
        item["status"] = "passed";report["controls"].append(item)
        report["postflight"] = json.loads(base.run(host, preflight))
        report["fresh_edge_ssh_hostname"] = base.run(edge, ["hostname"]).strip()
        report["total_frames_sent"] = 6
        report["status"] = "passed_six_scoped_frames_current_host_boundary"
    except Exception as error:
        report["status"] = "failed_or_incomplete_do_not_boot_actors";report["error"] = repr(error)
    finally:
        for connection in (edge, soc, host):
            if connection is not None:connection.close()
        report["recorded_at_utc"] = datetime.now(timezone.utc).isoformat()
        report["source_sha256"] = {name: hashlib.sha256((local / name).read_bytes()).hexdigest() for name in
                                   ("operator_owned_guard_packet_controls.py", "operator_boundary_probe.py", "operator_owned_guard_packet_recovery.py")}
        path = local / ("host-guard-packet-controls-recovered-" + stamp + ".json")
        with path.open("x", encoding="utf-8") as stream:json.dump(report, stream, indent=2);stream.write("\n")
        print(json.dumps({"report": str(path), "status": report["status"], "controls": len(report["controls"]), "error": report.get("error")}))
    if report["status"].startswith("failed"):raise SystemExit(2)


if __name__ == "__main__":main()
