"""Persistence failure boundaries; no native commands, services or rule changes."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import guest_boundary as boundary
import install_persistence as installer


def table(role="dmz"):
    name = boundary.table_name(role)
    entries = [{"metainfo": {"version": "fixture", "json_schema_version": 1}},
               {"table": {"family": "inet", "name": name, "comment": boundary.OWNERS[role], "handle": 7}}]
    for chain in ("input", "output", "forward"):
        entries += [{"chain": {"family": "inet", "table": name, "name": chain,
                               "type": "filter", "hook": chain, "prio": 0, "policy": "drop", "handle": 8}},
                    {"rule": {"family": "inet", "table": name, "chain": chain, "handle": 9,
                              "expr": [{"counter": {"packets": 31, "bytes": 510}}, {"drop": None}]}}]
    return {"nftables": entries}


def batch(role="dmz"):
    name = boundary.table_name(role)
    lines = [f'create table inet {name} {{ comment "{boundary.OWNERS[role]}"; }}']
    for chain in ("input", "output", "forward"):
        lines += [f"add chain inet {name} {chain} {{ type filter hook {chain} priority 0; policy drop; }}",
                  f"add rule inet {name} {chain} counter drop"]
    return ("\n".join(lines) + "\n").encode()


def network(role="dmz"):
    links = [{"ifname": "lo", "mtu": 65536}]
    addresses = [{"ifname": "lo", "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]}]
    routes = []
    import ipaddress
    for name, mac, address in boundary.BINDINGS[role]:
        interface = ipaddress.ip_interface(address)
        links.append({"ifname": name, "address": mac, "mtu": 1500})
        addresses.append({"ifname": name, "addr_info": [{"family": "inet", "local": str(interface.ip), "prefixlen": interface.network.prefixlen}]})
        routes.append({"dst": str(interface.network), "dev": name, "protocol": "kernel", "scope": "link", "prefsrc": str(interface.ip), "flags": []})
    default = {"soc": ("ens3", "192.168.125.2"), "dmz": ("dmz", "10.10.10.1"), "internal": ("servers", "10.10.30.1")}.get(role)
    if default:routes.append({"dst": "default", "dev": default[0], "gateway": default[1], "protocol": "static", "flags": []})
    return {"links": links, "addresses": addresses, "routes": routes, "forwarding": {"ipv4": "0", "ipv6": "0"}}


class FakeRuntime:
    def __init__(self, role="dmz", exists=True):
        self.role, self.exists = role, exists
        self.calls, self.extra_tables = [], []
        self.kernel, self.snapshot = table(role), network(role)
        self.machine = {"hostname": boundary.ROLE_NAMES[role], "machine_id": "a" * 32}
        self.race = False
        self.fail_apply = False

    def identity(self):return copy.deepcopy(self.machine)
    def network(self, *, deadline=None):return copy.deepcopy(self.snapshot)
    def tables(self):return ([("inet", boundary.table_name(self.role))] if self.exists else []) + self.extra_tables
    def table(self, name):return copy.deepcopy(self.kernel)
    def command(self, argv):
        self.calls.append(argv)
        if "--check" in argv:
            if self.race:self.extra_tables.append(("ip", "foreign"))
        elif "--file" in argv:
            if self.fail_apply:raise subprocess.SubprocessError("fixture-uncertain-native-result")
            self.exists = True
        return ""


def profile(runtime):
    raw = batch(runtime.role)
    return {"schema_version": 1, "role": runtime.role, "table": boundary.table_name(runtime.role),
            "batch_sha256": boundary.digest(raw), "kernel_fingerprint": boundary.fingerprint(runtime.kernel, runtime.role),
            "identity": runtime.identity(), "network": boundary.normalized_network(runtime.role, runtime.network()),
            "confirmation_sha256": "b" * 64, "routing_profile": "nonrouting-v1"}


class Clock:
    def __init__(self):self.now = 0.
    def __call__(self):return self.now
    def sleep(self, seconds):self.now += seconds


def guest_renderer():
    path = Path(__file__).parent.parent / "guest-policies/render_guest_policy.py"
    spec = importlib.util.spec_from_file_location("routing_profile_fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GuestPersistenceTests(unittest.TestCase):
    def test_soc_enrollment_pins_actual_native_hostname_without_renaming_guest(self):
        runtime = FakeRuntime("soc")
        runtime.machine = {"hostname": "SOC-LAB02", "machine_id": "a" * 32}
        enrolled = profile(runtime)
        self.assertEqual(boundary.validate_profile(enrolled), "soc")
        self.assertEqual(boundary.ensure_boundary(enrolled, batch("soc"), runtime, "verify")["status"],
                         "existing_verified_without_rule_changes")
        changed = copy.deepcopy(enrolled)
        changed["identity"]["hostname"] = "SOC"
        with self.assertRaisesRegex(boundary.Refused, "invalid_enrolled_guest_identity"):
            boundary.validate_profile(changed)
        self.assertEqual(runtime.calls, [])

    def test_native_table_inventory_allows_optional_string_comment_but_not_other_shapes(self):
        raw = {"nftables": [{"metainfo": {"version": "fixture"}}, {"table": {
            "family": "inet", "name": "lab02_soc_filter", "handle": 7,
            "comment": boundary.OWNERS["soc"]}}]}
        self.assertEqual(boundary.table_set(raw), [("inet", "lab02_soc_filter")])
        for field, value in (("comment", 1), ("refcnt", 1), ("flags", ["dormant"])):
            changed = copy.deepcopy(raw)
            changed["nftables"][1]["table"][field] = value
            with self.subTest(field=field), self.assertRaises(boundary.Refused):boundary.table_set(changed)

    def test_existing_confirmed_tables_are_only_verified_for_all_five_guests(self):
        for role in boundary.ROLE_NAMES:
            with self.subTest(role=role):
                runtime = FakeRuntime(role)
                result = boundary.ensure_boundary(profile(runtime), batch(role), runtime, "load")
                self.assertEqual(result["status"], "existing_verified_without_rule_changes")
                self.assertEqual(runtime.calls, [])
                self.assertFalse(result["forwarding_changed"])

    def test_empty_early_boot_checks_atomically_creates_and_verifies_exact_table(self):
        runtime = FakeRuntime(exists=False)
        approved = profile(runtime)
        for row in runtime.snapshot["addresses"]:
            if row["ifname"] != "lo":row["addr_info"] = []
        runtime.snapshot["routes"] = []
        result = boundary.ensure_boundary(approved, batch(), runtime, "load")
        self.assertEqual(result["status"], "created_and_verified")
        self.assertEqual(runtime.calls, [[boundary.NFT, "--check", "--file", str(boundary.CONFIG / "policy.nft")],
                                         [boundary.NFT, "--file", str(boundary.CONFIG / "policy.nft")]])

    def test_missing_table_after_network_never_causes_a_late_reapply(self):
        runtime = FakeRuntime(exists=False)
        with self.assertRaisesRegex(boundary.Refused, "missing_after_network"):
            boundary.ensure_boundary(profile(runtime), batch(), runtime, "verify")
        self.assertEqual(runtime.calls, [])

    def test_optional_netplan_addresses_may_arrive_after_network_online_with_bounded_read_only_wait(self):
        runtime = FakeRuntime()
        approved = profile(runtime)
        complete = copy.deepcopy(runtime.snapshot)
        pending = copy.deepcopy(complete)
        pending["addresses"][1]["addr_info"] = []
        pending["routes"] = []
        snapshots = iter((pending, complete))
        runtime.network = lambda **kwargs: next(snapshots)
        clock = Clock()
        result = boundary.ensure_boundary(approved, batch(), runtime, "verify", wait_seconds=1,
                                          clock=clock, sleeper=clock.sleep)
        self.assertEqual(result["status"], "existing_verified_without_rule_changes")
        self.assertEqual(clock.now, .25)
        self.assertEqual(runtime.calls, [])

    def test_missing_readiness_times_out_but_unexpected_addresses_fail_without_sleep(self):
        for unexpected in (False, True):
            with self.subTest(unexpected=unexpected):
                runtime = FakeRuntime()
                approved = profile(runtime)
                if unexpected:runtime.snapshot["addresses"][1]["addr_info"][0]["local"] = "10.10.40.99"
                else:runtime.snapshot["addresses"][1]["addr_info"] = []
                clock = Clock()
                with self.assertRaises(boundary.Refused):
                    boundary.ensure_boundary(approved, batch(), runtime, "verify", wait_seconds=1,
                                             clock=clock, sleeper=clock.sleep)
                self.assertEqual(clock.now, 0 if unexpected else 1)
                self.assertEqual(runtime.calls, [])

    def test_kernel_policy_changed_during_readiness_wait_refuses_without_reapply(self):
        runtime = FakeRuntime()
        approved = profile(runtime)
        pending = copy.deepcopy(runtime.snapshot)
        pending["addresses"][1]["addr_info"] = []
        snapshots = iter((pending, runtime.snapshot))
        runtime.network = lambda **kwargs: copy.deepcopy(next(snapshots))
        clock = Clock()
        def sleeping(seconds):
            clock.sleep(seconds)
            runtime.kernel["nftables"][-1]["rule"]["expr"] = [{"accept": None}]
        with self.assertRaisesRegex(boundary.Refused, "changed_during_address_wait"):
            boundary.ensure_boundary(approved, batch(), runtime, "verify", wait_seconds=1,
                                     clock=clock, sleeper=sleeping)
        self.assertEqual(runtime.calls, [])

    def test_edge_routing_is_an_explicit_profile_bound_to_the_exact_services_candidate(self):
        raw = guest_renderer().render_edge("services-candidate").encode()
        self.assertEqual(boundary.digest(raw), boundary.EDGE_SERVICES_BATCH_SHA256)
        runtime = FakeRuntime("edge")
        kernel_sha = boundary.fingerprint(runtime.kernel, "edge")
        confirmation = {"schema_version": 1, "status": "fresh_ssh_confirmed", "role": "edge", "table": "lab02_edge_filter",
                        "boot_id": "fixture-boot", "batch_sha256": boundary.digest(raw),
                        "kernel_fingerprint": kernel_sha, "confirmed_epoch": 90}
        runtime.snapshot["forwarding"]["ipv4"] = "1"
        with self.assertRaises(boundary.Refused):
            installer.enrollment("edge", raw, boundary.digest(raw), kernel_sha, json.dumps(confirmation).encode(), runtime, "fixture-boot", 100)
        enrolled = installer.enrollment("edge", raw, boundary.digest(raw), kernel_sha,
                                        json.dumps(confirmation).encode(), runtime, "fixture-boot", 100, edge_routing=True)
        self.assertEqual(enrolled["routing_profile"], "edge-services-routing-v1")
        self.assertEqual(runtime.calls, [])
        for role, routing, sha in (("dmz", "edge-services-routing-v1", boundary.digest(raw)),
                                   ("edge", "edge-services-routing-v1", boundary.digest(batch("edge"))),
                                   ("edge", "unknown-routing", boundary.digest(raw))):
            with self.subTest(role=role, routing=routing), self.assertRaises(boundary.Refused):
                boundary.expected_forwarding(role, routing, sha)
        runtime.snapshot["forwarding"]["ipv6"] = "1"
        with self.assertRaises(boundary.Refused):boundary.ensure_boundary(enrolled, raw, runtime, "load")

    def test_corrupt_profile_routes_and_existing_install_files_are_preserved_before_any_mutation(self):
        runtime = FakeRuntime(exists=False)
        for field, value in (("routing_profile", "automatic"), ("role", ["dmz"]), ("unknown", True)):
            approved = profile(runtime)
            approved[field] = value
            with self.subTest(field=field), self.assertRaises(boundary.Refused):
                boundary.ensure_boundary(approved, batch(), runtime, "load")
        approved = profile(runtime)
        approved["network"]["routes"][0]["refcnt"] = 1
        with self.assertRaises(boundary.Refused):boundary.ensure_boundary(approved, batch(), runtime, "load")
        self.assertEqual(runtime.calls, [])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.conf"
            path.write_bytes(b"preserve-current")
            with self.assertRaises(boundary.Refused):installer.install_files({path: (b"replacement", 0o600)})
            self.assertEqual(path.read_bytes(), b"preserve-current")

    def test_extra_tables_rules_base_chains_or_refcounts_are_not_normalized_away(self):
        for change in ("foreign_table", "extra_rule", "extra_chain", "refcount", "table_flags", "priority"):
            with self.subTest(change=change):
                runtime = FakeRuntime()
                approved = profile(runtime)
                if change == "foreign_table":runtime.extra_tables.append(("ip", "filter"))
                elif change == "extra_rule":runtime.kernel["nftables"].append(copy.deepcopy(runtime.kernel["nftables"][-1]))
                elif change == "extra_chain":runtime.kernel["nftables"].append(copy.deepcopy(runtime.kernel["nftables"][2]))
                elif change == "refcount":runtime.kernel["nftables"][1]["table"]["refcnt"] = 1
                elif change == "table_flags":runtime.kernel["nftables"][1]["table"]["flags"] = ["dormant"]
                else:runtime.kernel["nftables"][2]["chain"]["prio"] = -5
                with self.assertRaises(boundary.Refused):boundary.ensure_boundary(approved, batch(), runtime, "load")
                self.assertEqual(runtime.calls, [])

    def test_only_handles_metainfo_and_counter_totals_are_volatile(self):
        first, second = table(), table()
        second["nftables"][0]["metainfo"]["version"] = "different"
        second["nftables"][1]["table"]["handle"] = 100
        second["nftables"][3]["rule"]["expr"][0]["counter"] = {"packets": 100, "bytes": 200}
        self.assertEqual(boundary.fingerprint(first, "dmz"), boundary.fingerprint(second, "dmz"))
        second["nftables"][3]["rule"]["expr"].append({"quota": {"bytes": 100}})
        third = copy.deepcopy(second)
        third["nftables"][3]["rule"]["expr"][-1]["quota"]["bytes"] = 200
        self.assertNotEqual(boundary.fingerprint(second, "dmz"), boundary.fingerprint(third, "dmz"))

    def test_wrong_guest_mac_address_route_extra_nic_and_edge_forwarding_refuse(self):
        for change in ("hostname", "machine_id", "mac", "address", "route", "extra_nic", "kind", "forwarding", "loopback"):
            with self.subTest(change=change):
                runtime = FakeRuntime("edge")
                approved = profile(runtime)
                if change == "hostname":runtime.machine["hostname"] = "SOC"
                elif change == "machine_id":runtime.machine["machine_id"] = "c" * 32
                elif change == "mac":runtime.snapshot["links"][1]["address"] = "52:54:00:00:00:ff"
                elif change == "address":runtime.snapshot["addresses"][1]["addr_info"][0]["local"] = "10.10.40.99"
                elif change == "route":runtime.snapshot["routes"].append({"dst": "default", "gateway": "10.10.40.20", "dev": "mgmt"})
                elif change == "extra_nic":runtime.snapshot["links"].append({"ifname": "uplink", "mtu": 1500})
                elif change == "kind":runtime.snapshot["links"][1]["linkinfo"] = {"info_kind": "dummy"}
                elif change == "forwarding":runtime.snapshot["forwarding"]["ipv4"] = "1"
                else:runtime.snapshot["addresses"][0]["addr_info"].append({"family": "inet", "local": "10.99.0.1", "prefixlen": 32})
                with self.assertRaises(boundary.Refused):boundary.ensure_boundary(approved, batch("edge"), runtime, "load")
                self.assertEqual(runtime.calls, [])

    def test_check_race_and_uncertain_create_never_trigger_delete_flush_or_retry(self):
        for fault in ("race", "apply", "posthash"):
            with self.subTest(fault=fault):
                runtime = FakeRuntime(exists=False)
                approved = profile(runtime)
                if fault == "race":runtime.race = True
                elif fault == "apply":runtime.fail_apply = True
                else:runtime.kernel["nftables"][-1]["rule"]["expr"] = [{"accept": None}]
                with self.assertRaises((boundary.Refused, subprocess.SubprocessError)):
                    boundary.ensure_boundary(approved, batch(), runtime, "load")
                self.assertFalse(any("delete" in c or "flush" in c for c in runtime.calls))
                self.assertLessEqual(sum("--file" in c and "--check" not in c for c in runtime.calls), 1)

    def test_batch_digest_include_global_flush_other_table_and_duplicate_serialized_members_refuse(self):
        runtime = FakeRuntime(exists=False)
        for suffix in (b"flush ruleset\n", b'include "/etc/nftables.conf"\n', b"create table ip other\n",
                       b"add rule inet lab02_dmz_filter input accept; flush ruleset\n"):
            candidate = batch() + suffix
            approved = profile(runtime)
            approved["batch_sha256"] = boundary.digest(candidate)
            with self.subTest(suffix=suffix), self.assertRaises(boundary.Refused):
                boundary.ensure_boundary(approved, candidate, runtime, "load")
        self.assertEqual(runtime.calls, [])
        with self.assertRaises(boundary.Refused):boundary.load_json('{"role":"soc","role":"dmz"}')

    def test_installation_enrollment_requires_current_boot_confirmation_and_has_zero_nft_writes(self):
        runtime = FakeRuntime()
        batch_sha, kernel_sha = boundary.digest(batch()), boundary.fingerprint(runtime.kernel, "dmz")
        confirmation = {"schema_version": 1, "status": "fresh_ssh_confirmed", "role": "dmz", "table": "lab02_dmz_filter",
                        "boot_id": "fixture-boot", "batch_sha256": batch_sha, "kernel_fingerprint": kernel_sha, "confirmed_epoch": 90}
        raw = json.dumps(confirmation).encode()
        enrolled = installer.enrollment("dmz", batch(), batch_sha, kernel_sha, raw, runtime, "fixture-boot", 100)
        self.assertEqual(enrolled["confirmation_sha256"], boundary.digest(raw))
        self.assertEqual(runtime.calls, [])
        for field, value in (("boot_id", "old-boot"), ("status", "planned"), ("role", "soc"),
                             ("batch_sha256", "0" * 64), ("confirmed_epoch", True)):
            changed = {**confirmation, field: value}
            with self.subTest(field=field), self.assertRaises(boundary.Refused):
                installer.enrollment("dmz", batch(), batch_sha, kernel_sha, json.dumps(changed).encode(), runtime, "fixture-boot", 100)
        self.assertEqual(runtime.calls, [])

    def test_units_and_owned_dropins_order_network_and_actual_business_services_without_enabling_them(self):
        directory = Path(__file__).parent
        sources = {name: (directory / name).read_bytes() for name in ("guest_boundary.py", installer.LOAD, installer.VERIFY)}
        self.assertIn(b"Before=network-pre.target", sources[installer.LOAD])
        self.assertIn(b"After=lab02-guest-boundary-load.service network-online.target", sources[installer.VERIFY])
        for role in boundary.ROLE_NAMES:
            runtime = FakeRuntime(role)
            approved = profile(runtime)
            raw = b"fixture-confirmation"
            approved["confirmation_sha256"] = boundary.digest(raw)
            files = installer.installation_files(approved, batch(role), raw, sources)
            network_gate = files[installer.UNITS / "systemd-networkd.service.d/50-lab02-guest-boundary.conf"][0]
            self.assertIn(b"Requires=lab02-guest-boundary-load.service", network_gate)
            for service in ("ssh.service", "ssh.socket", *installer.BUSINESS[role]):
                self.assertIn(b"Requires=lab02-guest-boundary-verify.service", files[installer.UNITS / (service + ".d") / "50-lab02-guest-boundary.conf"][0])
            if role == "dmz":
                self.assertIn(installer.UNITS / "apache2.service.d/50-lab02-guest-boundary.conf", files)
                self.assertNotIn(installer.UNITS / "nginx.service.d/50-lab02-guest-boundary.conf", files)
            self.assertFalse(any(str(p).endswith("nftables.conf") or p.name == "nftables.service" for p in files))

    def test_supported_renderer_batches_validate_without_loading_or_changing_renderer_sources(self):
        base = Path(__file__).resolve().parent.parent
        for name, path in (("guest", base / "guest-policies/render_guest_policy.py"),
                           ("managed", base / "managed-policies/render_managed_policy.py")):
            spec = importlib.util.spec_from_file_location("fixture_" + name, path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            if name == "guest":
                boundary.validate_batch(module.render_soc(None, ["192.168.125.2"], ["91.189.91.157"]).encode(), "soc")
                for policy in ("bootstrap", "services-candidate"):
                    boundary.validate_batch(module.render_edge(policy).encode(), "edge")
            else:
                for role in module.ROLES:
                    for policy in module.POLICIES:boundary.validate_batch(module.render(role, policy).encode(), role)


if __name__ == "__main__":unittest.main()
