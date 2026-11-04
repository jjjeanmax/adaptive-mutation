"""Reject wrong-target firewall apply and preserve narrow transport boundaries."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parents[1]
DIRECTORY = HERE / "deployment" / "eve-ng-network" / "managed-policies"
sys.path.insert(0, str(DIRECTORY))
import render_managed_policy as policy
import first_apply


def inventory(role):
    links = [{"ifname": "lo", "address": "00:00:00:00:00:00"}]
    addresses = [{"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]}]
    routes = []
    for name, item in policy.bindings(role).items():
        ip, prefix = item["address"].split("/")
        links.append({"ifname": name, "address": item["mac"], "link_type": "ether"})
        addresses.append({"ifname": name, "addr_info": [{"family": "inet", "local": ip, "prefixlen": int(prefix)},
                                                         {"family": "inet6", "local": "fe80::1234", "prefixlen": 64, "scope": "link"}]})
        routes.append({"dst": str(policy.ipaddress.ip_interface(item["address"]).network), "dev": name})
    if role != "mtd":
        routes.append({"dst": "default", "dev": "dmz" if role == "dmz" else "servers",
                       "gateway": "10.10.10.1" if role == "dmz" else "10.10.30.1"})
    return [links, addresses, routes, {"ipv4": "0", "ipv6": "0"}]


class ManagedGuestFirewallTests(unittest.TestCase):
    def test_self_contained_contract_matches_separate_image_network_plan(self):
        for role in policy.ROLES:
            plan = json.loads((HERE / "deployment" / "eve-ng" / "role-profiles" / (role + ".network.json")).read_text())
            expected = {item["name"]: {key: item[key] for key in ("name", "mac", "address")} for item in plan["interfaces"]}
            self.assertEqual(policy.bindings(role), expected)
            policy.validate_inventory(role, *inventory(role))

    def test_wrong_runtime_mac_address_route_forwarding_or_extra_link_refuses(self):
        cases = []
        changed = inventory("dmz"); changed[0][1]["address"] = "52:54:20:02:05:00"; cases.append(changed)
        changed = inventory("dmz"); changed[1][1]["addr_info"][0]["local"] = "10.10.40.5"; cases.append(changed)
        changed = inventory("dmz"); changed[2][-1]["gateway"] = "192.168.125.2"; cases.append(changed)
        changed = inventory("dmz"); changed[3]["ipv4"] = "1"; cases.append(changed)
        changed = inventory("dmz"); changed[0].append({"ifname": "external", "address": "52:54:20:02:99:00"}); cases.append(changed)
        changed = inventory("dmz"); changed[1][1]["addr_info"].append({"family": "inet6", "local": "2001:db8::2", "prefixlen": 64, "scope": "global"}); cases.append(changed)
        for value in cases:
            with self.subTest(inventory=value), self.assertRaises(ValueError):
                policy.validate_inventory("dmz", *value)

    def test_all_network_accepts_have_interface_endpoint_and_port_scope(self):
        for role in policy.ROLES:
            text = policy.render(role, "services-candidate")
            self.assertEqual(text.count("policy drop;"), 3)
            for line in text.splitlines():
                if " accept" not in line or 'name "lo"' in line:
                    continue
                self.assertRegex(line, r"[io]ifname ")
                self.assertIn("ip saddr", line)
                self.assertIn("ip daddr", line)
                self.assertTrue(" dport " in line or " sport " in line or "icmp type" in line)
                self.assertNotIn(" forward ", line)
            self.assertIn("meta nfproto != ipv4 counter drop", text)
            self.assertNotIn("flush", text)
            self.assertNotIn("masquerade", text)

    def test_bootstrap_and_controller_do_not_open_service_or_collector_ports(self):
        for role in policy.ROLES:
            text = policy.render(role)
            accepts = [line for line in text.splitlines() if "accept" in line and 'name "lo"' not in line]
            self.assertEqual(len(accepts), 2)
            self.assertTrue(all("mgmt" in line and "22" in line and policy.SOC in line for line in accepts))
        self.assertNotIn("8443", policy.render("mtd", "services-candidate"))

    def test_wrong_ssh_transport_and_invalid_ports_refuse(self):
        self.assertEqual(policy.ssh_transport("mtd", "10.10.40.20 53001 10.10.40.7 22"),
                         ("10.10.40.20", "53001", "10.10.40.7", "22"))
        for value in ("", "192.168.125.1 53001 10.10.40.7 22", "10.10.40.20 53001 10.10.40.5 22",
                      "10.10.40.20 0 10.10.40.7 22", "10.10.40.20 65536 10.10.40.7 22", "10.10.40.20 53001 10.10.40.7 443"):
            with self.subTest(transport=value), self.assertRaises(ValueError):
                policy.ssh_transport("mtd", value)

    def test_kernel_fingerprint_ignores_counters_but_detects_changed_verdict(self):
        original = {"nftables": [{"metainfo": {"json_schema_version": 1}},
                                 {"rule": {"handle": 4, "expr": [{"counter": {"packets": 1, "bytes": 20}}, {"accept": None}]}}]}
        changed = copy.deepcopy(original)
        changed["nftables"][1]["rule"]["handle"] = 9
        changed["nftables"][1]["rule"]["expr"][0]["counter"] = {"packets": 999, "bytes": 10000}
        self.assertEqual(first_apply.fingerprint(original), first_apply.fingerprint(changed))
        changed["nftables"][1]["rule"]["expr"][-1] = {"drop": None}
        self.assertNotEqual(first_apply.fingerprint(original), first_apply.fingerprint(changed))


if __name__ == "__main__":
    unittest.main()
