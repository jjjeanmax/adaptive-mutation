"""Fixture-only EVE7 boundary tests; fixture names are never deployment names."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

DIRECTORY = Path(__file__).parents[1] / "deployment/eve-ng-network"
sys.path.insert(0, str(DIRECTORY))
import eve7_preflight as preflight
import render_host_guard as legacy


class Eve7HostGuardTests(unittest.TestCase):
    def fixture(self, actors=False):
        fp = preflight.load_fingerprint(DIRECTORY / "eve7-reviewed-boot-20261104.json")
        # Minimal reviewed fixture vendor policies. Live fingerprints remain
        # separately frozen in the source JSON; no Linux commands run here.
        vendors = {name: {"nftables": [{"table": {"family": "bridge", "name": name, "handle": 7}},
                    {"chain": {"family": "bridge", "table": name, "name": "forward", "type": "filter",
                               "hook": "forward", "prio": 0, "policy": "accept", "handle": 8}}]}
                   for name in ("filter", "eve_l2_manager")}
        fp["vendor_tables"] = {name: preflight.digest_json(preflight.normalized(value)) for name, value in vendors.items()}
        inv = {"schema_version": 1, "lab_path": "/Lab02.unl", "lab_uuid": "12345678-1234-4234-8234-123456789abc",
               "observed_at_utc": "2026-11-04T15:29:11Z", "mode": "all_internal_no_host_address", "networks": {}}
        ids = {"EXT": 2, "DMZ": 3, "USERS": 4, "SERVERS": 5, "MGMT": 6, "SOC-NET": 7}
        links = [{"ifname": "pnet0", "ifindex": 1, "linkinfo": {"info_kind": "bridge", "info_data": {"vlan_filtering": 0}}}]
        for role, network in ids.items():
            inv["networks"][role] = {"eve_network_id": network, "ifname": "fixturebr" + str(network), "ifindex": 10 + network, "ports": []}
            links.append({"ifname": "fixturebr" + str(network), "ifindex": 10 + network,
                          "linkinfo": {"info_kind": "bridge", "info_data": {"vlan_filtering": 0}}})
        nodes, pairs, tc = [], {}, {}
        counter = 100
        running = set(range(1, 8 if actors else 6))
        for node in sorted(running):
            nics = []
            for index, (mac, role) in enumerate(preflight.PLAN[node]):
                tap, pun, bun = (prefix + str(node) + "_" + str(index) for prefix in ("ftap", "fpun", "fbun"))
                bridge = "pnet0" if role == "CLOUD0" else inv["networks"][role]["ifname"]
                nics.append({"netdev": "net" + str(index), "mac": mac, "tap": tap})
                links.extend([
                    {"ifname": tap, "ifindex": counter, "linkinfo": {"info_kind": "tun", "info_data": {"type": "tap"}}},
                    {"ifname": pun, "ifindex": counter + 1, "link": bun, "linkinfo": {"info_kind": "veth"}},
                    {"ifname": bun, "ifindex": counter + 2, "link": pun, "master": bridge,
                     "linkinfo": {"info_kind": "veth", "info_slave_data": {key: False for key in
                                  ("hairpin", "proxy_arp", "neigh_suppress", "vlan_tunnel", "isolated", "locked")}}},
                ])
                pairs[counter] = counter + 1; pairs[counter + 1] = counter
                counter += 3
                if role != "CLOUD0":
                    inv["networks"][role]["ports"].append(bun)
                for name, kind in ((tap, "tap"), (pun, "pun"), (bun, "bun")):
                    tc[name] = {"qdisc": copy.deepcopy(fp["qdiscs"][kind]),
                                "ingress": [] if kind == "bun" else copy.deepcopy(fp["tc_ingress"]), "egress": []}
            nodes.append({"node_id": node, "lab_uuid": inv["lab_uuid"], "nics": nics})
        addresses = [{"ifname": link["ifname"], "addr_info": []} for link in links]
        for item in inv["networks"].values():
            tc[item["ifname"]] = {"qdisc": [], "ingress": [], "egress": []}
        addresses[0]["addr_info"] = [{"family": "inet", "local": "192.168.125.10", "prefixlen": 24}]
        snapshot = {"links": links, "addresses": addresses, "nodes": nodes, "pairs": pairs,
                    "program": copy.deepcopy(fp["program"]), "map": copy.deepcopy(fp["map"]),
                    "program_xlated_sha256": fp["program_xlated_sha256"], "tables": vendors, "tc": tc,
                    "sysctls": copy.deepcopy(fp["sysctls"]), "legacy_modules": []}
        return inv, snapshot, fp, running

    def assert_refused(self, inv, snapshot, fp, nodes, pattern=None):
        if pattern:
            with self.assertRaisesRegex(ValueError, pattern):
                preflight.validate(inv, snapshot, fp, nodes)
        else:
            with self.assertRaises((ValueError, KeyError)):
                preflight.validate(inv, snapshot, fp, nodes)

    def owned(self, inv):
        name = legacy.table_name(inv)
        return {"nftables": [
            {"table": {"family": "bridge", "name": name, "handle": 90, "comment": "Lab02 host-delivery guard v1: " + inv["lab_uuid"]}},
            {"set": {"family": "bridge", "table": name, "name": "guarded_bridges", "type": "ifname", "handle": 91,
                     "elem": [row["ifname"] for row in inv["networks"].values()]}},
            {"chain": {"family": "bridge", "table": name, "name": "host_delivery", "type": "filter", "hook": "input", "prio": -200, "policy": "accept", "handle": 92}},
            {"rule": {"family": "bridge", "table": name, "chain": "host_delivery", "handle": 93,
                      "comment": "Block host delivery from all Lab02 internal bridges",
                      "expr": [{"match": {"op": "==", "left": {"meta": {"key": "ibrname"}}, "right": "@guarded_bridges"}},
                               {"counter": {"packets": 12, "bytes": 720}}, {"drop": None}]}},
        ]}

    def test_valid_veth_path_passes_without_weakening_legacy_validator(self):
        inv, snapshot, fp, nodes = self.fixture()
        result = preflight.validate(inv, snapshot, fp, nodes)
        self.assertEqual(result["checked_internal_devices"], 45)
        self.assertEqual(result["checked_qemu_nics"], 14)
        with self.assertRaisesRegex(ValueError, "not an observed TAP"):
            legacy.validate_runtime(inv, snapshot["links"], snapshot["addresses"], {"nftables": []})
        self.assertNotIn("flush", legacy.render(inv))

    def test_new_idle_actor_ports_keep_same_owned_bridge_batch(self):
        before = self.fixture()
        after = self.fixture(actors=True)
        self.assert_refused(*after[:3], before[3], "Running nodes differ")
        result = preflight.validate(*after)
        self.assertEqual(result["checked_qemu_nics"], 16)
        self.assertEqual(legacy.render(before[0]), legacy.render(after[0]))
        stale = list(copy.deepcopy(after))
        stale[0] = before[0]
        self.assert_refused(*stale, "Bridge members differ")

    def test_ipv4_or_ipv6_on_every_path_kind_refuses_without_removal(self):
        inv, snapshot, fp, nodes = self.fixture()
        for name in ("fixturebr2", "ftap3_1", "fpun3_1", "fbun3_1"):
            for family, address in (("inet", "198.18.0.254"), ("inet6", "fe80::1")):
                with self.subTest(name=name, family=family):
                    bad = copy.deepcopy(snapshot)
                    next(item for item in bad["addresses"] if item["ifname"] == name)["addr_info"] = [{"family": family, "local": address}]
                    self.assert_refused(inv, bad, fp, nodes, "host address")

    def test_changed_bpf_program_map_or_redirect_binding_refuses(self):
        inv, snapshot, fp, nodes = self.fixture()
        for mutate in (
            lambda s: s["program"].update(tag="unknown"),
            lambda s: s.update(program_xlated_sha256="0" * 64),
            lambda s: s["map"].update(max_entries=1),
            lambda s: s["pairs"].pop(100),
            lambda s: s["pairs"].update({9999: 9998}),
            lambda s: s["pairs"].update({100: 100}),
        ):
            bad = copy.deepcopy(snapshot); mutate(bad)
            self.assert_refused(inv, bad, fp, nodes)

    def test_wrong_segment_veth_peer_or_qemu_mac_refuses(self):
        inv, snapshot, fp, nodes = self.fixture()
        for mutate in (
            lambda s: next(link for link in s["links"] if link["ifname"] == "fbun3_1").update(master="pnet0"),
            lambda s: next(link for link in s["links"] if link["ifname"] == "fpun3_1").update(link="fbun3_2"),
            lambda s: s["nodes"][2]["nics"][0].update(mac="00:00:00:00:00:01"),
            lambda s: s["nodes"][2].update(lab_uuid="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
            lambda s: next(link for link in s["links"] if link["ifname"] == "fbun3_1")["linkinfo"]["info_slave_data"].update(proxy_arp=True),
            lambda s: next(link for link in s["links"] if link["ifname"] == "ftap3_1").update(xdp={"id": 999}),
        ):
            bad = copy.deepcopy(snapshot); mutate(bad)
            self.assert_refused(inv, bad, fp, nodes)

    def test_extra_tc_filters_qdisc_or_partial_protocol_refuses(self):
        inv, snapshot, fp, nodes = self.fixture()
        for mutate in (
            lambda s: s["tc"]["ftap3_1"]["ingress"][-1].update(protocol="ip"),
            lambda s: s["tc"]["fpun3_1"]["ingress"][-1]["options"].update({"direct-action": False}),
            lambda s: s["tc"]["fbun3_1"]["ingress"].append({"kind": "bpf"}),
            lambda s: s["tc"]["ftap3_1"]["egress"].append({"kind": "bpf"}),
            lambda s: s["tc"]["ftap3_1"]["qdisc"][-1].update(egress_block=999),
            lambda s: s["tc"]["fixturebr2"]["ingress"].append({"kind": "bpf"}),
            lambda s: s["tc"]["fixturebr6"]["egress"].append({"kind": "bpf"}),
        ):
            bad = copy.deepcopy(snapshot); mutate(bad)
            self.assert_refused(inv, bad, fp, nodes, "TC")

    def test_unknown_vendor_rules_bridge_tables_or_bridge_netfilter_refuses(self):
        inv, snapshot, fp, nodes = self.fixture()
        for mutate in (
            lambda s: s["tables"].update(unknown={"nftables": []}),
            lambda s: s["tables"]["filter"]["nftables"].append({"rule": {"drop": None}}),
            lambda s: s["sysctls"].update({"/proc/sys/net/bridge/bridge-nf-call-iptables": "1"}),
            lambda s: s["legacy_modules"].append("ebtable_broute"),
        ):
            bad = copy.deepcopy(snapshot); mutate(bad)
            self.assert_refused(inv, bad, fp, nodes)

    def test_owned_guard_health_requires_exact_uuid_hook_set_and_drop(self):
        inv, snapshot, fp, nodes = self.fixture()
        name = legacy.table_name(inv)
        snapshot["tables"][name] = self.owned(inv)
        self.assert_refused(inv, snapshot, fp, nodes, "guard presence")
        result = preflight.validate(inv, snapshot, fp, nodes, "present")
        self.assertEqual(result["guard_presence"], "present")
        for mutate in (
            lambda v: v["nftables"][0]["table"].update(comment="different owner"),
            lambda v: v["nftables"][1]["set"]["elem"].append("pnet0"),
            lambda v: v["nftables"][2]["chain"].update(prio=0),
            lambda v: v["nftables"][3]["rule"]["expr"].pop(),
        ):
            bad = copy.deepcopy(snapshot); mutate(bad["tables"][name])
            with self.assertRaises(ValueError):
                preflight.validate(inv, bad, fp, nodes, "present")


if __name__ == "__main__":
    unittest.main()
