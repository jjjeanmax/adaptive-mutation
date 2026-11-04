"""Role image contracts must not create management/data bypasses or trust claims."""
import base64
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

DEPLOYMENT = Path(__file__).resolve().parents[1] / "deployment" / "eve-ng"
spec = importlib.util.spec_from_file_location("role_image_config", DEPLOYMENT / "role_image_config.py")
config = importlib.util.module_from_spec(spec)
spec.loader.exec_module(config)
PUBLIC = "ssh-ed25519 " + base64.b64encode(b"test public wire-format fixture" * 2).decode()


def plan(role):
    return json.loads((DEPLOYMENT / "role-profiles" / f"{role}.network.json").read_text())


class RoleImageContractTests(unittest.TestCase):
    def test_six_plans_are_isolated_mac_matched_and_have_no_live_topology_claim(self):
        all_macs, all_addresses = set(), set()
        for role in config.ROLES:
            current = plan(role)
            before = copy.deepcopy(current)
            config.validate_plan(current, role)
            seed = config.render_seed(current, role, PUBLIC, instance_id="fixture-instance")
            network = json.loads(seed["network-config"])
            self.assertEqual(current, before)
            self.assertTrue(current["planned_only"])
            for interface in current["interfaces"]:
                self.assertNotIn(interface["mac"], all_macs)
                self.assertNotIn(interface["address"], all_addresses)
                all_macs.add(interface["mac"]); all_addresses.add(interface["address"])
                nic = network["ethernets"][interface["name"]]
                self.assertEqual(nic["match"], {"macaddress": interface["mac"]})
                self.assertFalse(nic["dhcp4"]); self.assertFalse(nic["dhcp6"])
                self.assertFalse(nic["accept-ra"])
                self.assertNotIn("pnet0", seed["network-config"])
            self.assertIn("net.ipv4.ip_forward=0", seed["role-sysctl.conf"])
        self.assertEqual(len(all_macs), 13)

    def test_actor_roles_have_serial_only_operator_access_and_mask_both_ssh_modes(self):
        for role in ("attacker", "users"):
            seed = config.render_seed(plan(role), role, PUBLIC)
            masked = seed["masked-units.txt"].splitlines()
            for unit in ("ssh.service", "sshd.service", "ssh.socket"):
                self.assertIn(unit, masked)
            self.assertIn("--autologin lab02", seed["serial-console.conf"])
            self.assertEqual(seed["operator-mode.txt"], "serial\n")
            self.assertNotIn("MGMT", [i["segment"] for i in plan(role)["interfaces"]])

    def test_server_ssh_binds_only_management_and_disables_password_root_and_socket(self):
        for role in ("edge", "dmz", "internal", "mtd"):
            current = plan(role); seed = config.render_seed(current, role, PUBLIC)
            management = current["interfaces"][0]["address"].split("/")[0]
            self.assertIn("ListenAddress " + management + "\n", seed["ssh-auth.conf"])
            for setting in ("PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no"):
                self.assertIn(setting, seed["ssh-auth.conf"])
            self.assertIn("ssh.socket", seed["masked-units.txt"])
            self.assertNotIn("--autologin", seed["serial-console.conf"])
            self.assertIn("network-online.target", seed["ssh-management.conf"])
            self.assertEqual(seed["operator-mode.txt"], "ssh-management\n")

    def test_unconfigured_business_daemons_remain_masked_and_boot_generates_no_workload(self):
        expected = {"edge": ["nftables.service", "suricata.service", "wg-quick@.service"],
                    "dmz": ["apache2.service"],
                    "internal": ["slapd.service", "named.service", "postgresql@.service", "smbd.service"]}
        for role, units in expected.items():
            seed = config.render_seed(plan(role), role, PUBLIC)
            for unit in units:
                self.assertIn(unit, seed["masked-units.txt"])
            data = json.loads(seed["user-data"].split("\n", 1)[1])
            self.assertNotIn("runcmd", data); self.assertNotIn("bootcmd", data)
            self.assertFalse(data["package_update"]); self.assertFalse(data["package_upgrade"])
            self.assertTrue(data["users"][0]["lock_passwd"])

    def test_extra_fields_and_types_cannot_supply_credentials_or_other_networks(self):
        invalid = []
        current = plan("edge"); current["scenario_id"] = "ground-truth"; invalid.append(current)
        current = plan("edge"); current["schema_version"] = True; invalid.append(current)
        current = plan("edge"); current["planned_only"] = 1; invalid.append(current)
        current = plan("edge"); current["first_mac"] = "52:54:20:02:01:00"; invalid.append(current)
        current = plan("edge"); current["interfaces"][0]["name"] = "lo"; invalid.append(current)
        current = plan("edge"); current["interfaces"][0]["address"] = "192.168.125.50/24"; invalid.append(current)
        current = plan("edge"); current["interfaces"][0]["address"] = "10.10.40.1/255.255.255.0"; invalid.append(current)
        current = plan("edge"); current["interfaces"][0]["password"] = "secret"; invalid.append(current)
        current = plan("edge"); current["interfaces"][0]["default_gateway"] = "10.10.40.254"; invalid.append(current)
        current = plan("edge"); current["interfaces"].reverse(); invalid.append(current)
        for current in invalid:
            with self.subTest(current=current), self.assertRaises(ValueError):
                config.validate_plan(current, "edge")

    def test_actor_management_interface_or_foreign_gateway_is_refused(self):
        for role in ("attacker", "users"):
            current = plan(role); current["interfaces"].append(plan("mtd")["interfaces"][0])
            with self.assertRaises(ValueError):
                config.validate_plan(current, role)
            current = plan(role); current["interfaces"][0]["default_gateway"] = "192.168.125.2"
            with self.assertRaises(ValueError):
                config.validate_plan(current, role)

    def test_public_key_only_contract_rejects_private_keys_and_authorized_keys_options(self):
        for value in ("-----BEGIN OPENSSH PRIVATE KEY-----", "command=\"x\" " + PUBLIC,
                      PUBLIC + "\n" + PUBLIC, "ssh-ed25519 !!!", "ssh-ed25519 YQ=="):
            with self.subTest(value=value), self.assertRaises(ValueError):
                config.read_public_key(value)
        self.assertEqual(config.read_public_key(PUBLIC + " human-comment"), PUBLIC)

    def test_common_manifest_rejects_changed_source_and_inconsistent_digest(self):
        digest = "a" * 64
        fields = {"status": "verified_common_offline_image", "profile": "lab02-common-noble-v1",
                  "source": config.BASE, "source_sha256": config.SOURCE_SHA,
                  "common": config.COMMON, "common_sha256": digest}
        manifest = "\n".join(f"{k}={v}" for k, v in fields.items())
        self.assertEqual(config.validate_common(manifest, digest + "  common.qcow2\n"), digest)
        for altered, check in ((manifest.replace(config.SOURCE_SHA, "b" * 64), digest + "  common.qcow2"),
                               (manifest, "c" * 64 + "  common.qcow2"),
                               (manifest + "\nprofile=other", digest + "  common.qcow2")):
            with self.assertRaises(ValueError):
                config.validate_common(altered, check)

    def test_duplicate_network_fields_fail_before_seed_rendering(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "network.json"
            file.write_text('{"role":"users","role":"edge"}')
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                config.load_json(file)

    def test_separate_instances_get_distinct_identity_without_changing_authorization(self):
        current = plan("mtd")
        first = config.render_seed(current, "mtd", PUBLIC)
        second = config.render_seed(current, "mtd", PUBLIC)
        self.assertNotEqual(json.loads(first["meta-data"])["instance-id"], json.loads(second["meta-data"])["instance-id"])
        self.assertEqual(first["user-data"], second["user-data"])
        identity = json.loads(first["identity.json"])
        self.assertNotIn("identity_verified", identity)
        self.assertNotIn("principal_id", identity)


if __name__ == "__main__":
    unittest.main()
