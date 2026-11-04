"""Inventory/host guard checks use fixtures only; never touch Linux networking."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


file = Path(__file__).resolve().parents[1] / "deployment/eve-ng-network/render_host_guard.py"
spec = importlib.util.spec_from_file_location("lab02_host_guard", file)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def inventory():
    # These are test fixture names, not observed EVE interface assignments.
    return {"schema_version": 1, "lab_path": "/Lab02.unl",
            "lab_uuid": "94871580-6c4a-417b-bd0b-ef8751df3ce3",
            "observed_at_utc": "2026-11-04T12:00:00Z", "mode": guard.MODE,
            "networks": {role: {"eve_network_id": i + 2, "ifname": f"fixturebr{i}",
                                 "ifindex": i + 20, "ports": [f"fixturetap{i}"]}
                         for i, role in enumerate(guard.ROLES)}}


def runtime(value):
    links, addresses = [], []
    for role in guard.ROLES:
        item = value["networks"][role]
        links.append({"ifname": item["ifname"], "ifindex": item["ifindex"],
                      "linkinfo": {"info_kind": "bridge"}})
        addresses.append({"ifname": item["ifname"], "addr_info": []})
        for i, port in enumerate(item["ports"]):
            links.append({"ifname": port, "ifindex": item["ifindex"] + 100 + i,
                          "master": item["ifname"],
                          "linkinfo": {"info_kind": "tun", "info_data": {"type": "tap"}}})
            addresses.append({"ifname": port, "addr_info": []})
    return links, addresses, {"nftables": [{"metainfo": {"version": "fixture"}}]}


class EveHostGuardTests(unittest.TestCase):
    def test_all_six_verified_bridges_render_only_a_host_input_chain(self):
        value = inventory()
        text = guard.render(value)
        self.assertIn("create table bridge lab02_host_948715806c4a417bbd0bef8751df3ce3", text)
        self.assertIn("hook input priority -200; policy accept", text)
        self.assertIn("meta ibrname @guarded_bridges counter drop", text)
        for item in value["networks"].values():
            self.assertIn(json.dumps(item["ifname"]), text)
        for forbidden in ("flush", "hook forward", "hook output", "ip daddr", "pnet0", "sysctl"):
            self.assertNotIn(forbidden, text)

    def test_foreign_or_unescaped_interfaces_cannot_enter_rules(self):
        for unsafe in ("pnet0", "pnet1", "nat0", "docker0", "virbr0", "br-123", "lo",
                       'port"; flush ruleset', "port*", "../port", "x" * 16):
            value = inventory()
            value["networks"]["EXT"]["ifname"] = unsafe
            with self.subTest(unsafe=unsafe), self.assertRaises(ValueError):
                guard.render(value)

    def test_incomplete_or_ambiguous_assignments_are_rejected(self):
        changes = [lambda v: v["networks"].pop("MGMT"),
                   lambda v: v.update(mode="data_only"),
                   lambda v: v.update(schema_version=True),
                   lambda v: v.update(lab_path="/AnotherLab.unl"),
                   lambda v: v.update(lab_uuid="00000000-0000-0000-0000-000000000000"),
                   lambda v: v.update(observed_at_utc="2026-11-04T12:00:00"),
                   lambda v: v["networks"]["EXT"].update(eve_network_id=True),
                   lambda v: v["networks"]["EXT"].update(ifindex=True),
                   lambda v: v["networks"]["EXT"].update(ports=[]),
                   lambda v: v["networks"]["DMZ"].update(ifname="fixturebr0"),
                   lambda v: v["networks"]["DMZ"].update(ports=["fixturetap0"]),
                   lambda v: v["networks"]["EXT"].update(ports=["fixturebr5"])]
        for change in changes:
            value = inventory()
            change(value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                guard.validate_inventory(value)

    def test_duplicate_json_keys_never_silently_override_roles(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "inventory.json"
            text = json.dumps(inventory()).replace('"schema_version": 1', '"schema_version": 1, "schema_version": 1')
            path.write_text(text)
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                guard.load_inventory(path)

    def test_runtime_matches_actual_bridge_kind_index_and_exact_tap_membership(self):
        value = inventory()
        original = copy.deepcopy(value)
        links, addresses, tables = runtime(value)
        guard.validate_runtime(value, links, addresses, tables)
        self.assertEqual(value, original)
        # iproute2 may represent a master as an ifindex rather than its name.
        links[1]["master"] = value["networks"]["EXT"]["ifindex"]
        guard.validate_runtime(value, links, addresses, tables)
        for property_name, replacement in (("ifindex", 999), ("linkinfo", {"info_kind": "openvswitch"})):
            modified = copy.deepcopy(links)
            modified[0][property_name] = replacement
            with self.subTest(property=property_name), self.assertRaises(ValueError):
                guard.validate_runtime(value, modified, addresses, tables)
        modified = copy.deepcopy(links)
        modified[1]["master"] = "anotherbridge"
        with self.assertRaisesRegex(ValueError, "ports differ"):
            guard.validate_runtime(value, modified, addresses, tables)
        modified = copy.deepcopy(links)
        modified[1]["linkinfo"]["info_kind"] = "veth"
        with self.assertRaisesRegex(ValueError, "TAP/TUN"):
            guard.validate_runtime(value, modified, addresses, tables)

    def test_any_host_address_including_ipv6_link_local_blocks_this_mode(self):
        value = inventory()
        for address in ({"family": "inet", "local": "10.10.40.254"},
                        {"family": "inet6", "local": "fe80::1", "scope": "link"}):
            links, addresses, tables = runtime(value)
            addresses[4]["addr_info"].append(address)
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "no host IPv4 or IPv6"):
                guard.validate_runtime(value, links, addresses, tables)

    def test_existing_own_or_foreign_bridge_table_is_never_replaced(self):
        value = inventory()
        for name in (guard.table_name(value), "vendor_rules"):
            links, addresses, tables = runtime(value)
            tables["nftables"].append({"table": {"family": "bridge", "name": name}})
            with self.subTest(name=name), self.assertRaises(ValueError):
                guard.validate_runtime(value, links, addresses, tables)

    def test_addressed_tap_and_unknown_nft_objects_fail_closed(self):
        value = inventory()
        links, addresses, tables = runtime(value)
        addresses[1]["addr_info"].append({"family": "inet6", "local": "fe80::2"})
        with self.assertRaisesRegex(ValueError, "TAP .* no host"):
            guard.validate_runtime(value, links, addresses, tables)
        for unknown in ({"unknown": {}}, {"table": {}}, None):
            links, addresses, tables = runtime(value)
            tables["nftables"].append(unknown)
            with self.subTest(unknown=unknown), self.assertRaises(ValueError):
                guard.validate_runtime(value, links, addresses, tables)


if __name__ == "__main__":
    unittest.main()
