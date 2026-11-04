"""Role image contracts must not create management/data bypasses or trust claims."""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

DEPLOYMENT = Path(__file__).resolve().parents[1] / "deployment" / "eve-ng"
spec = importlib.util.spec_from_file_location("role_image_config", DEPLOYMENT / "role_image_config.py")
config = importlib.util.module_from_spec(spec)
spec.loader.exec_module(config)
PUBLIC = "ssh-ed25519 " + base64.b64encode(b"test public wire-format fixture" * 2).decode()


def plan(role):
    return json.loads((DEPLOYMENT / "role-profiles" / f"{role}.network.json").read_text())


def noble_layout(expanded=False):
    # Actual pinned cloud-image layout: growing qcow2 to 12 GiB leaves a 2.5 GiB root.
    end = 12 * 1024**3 - 1024**2 - 1 if expanded else 3758079487
    spans = [(14, 1048576, 5242879), (15, 5242880, 116391935),
             (16, 116391936, 1073742335), (1, 1074790400, end)]
    return {"roots": ["/dev/sda1"], "mountpoints": {"/dev/sda1": "/"},
            "partition_table": "gpt", "filesystem": "ext4", "disk_bytes": 12 * 1024**3,
            "sector_bytes": 512,
            "partitions": [{"part_num": n, "part_start": start, "part_end": finish,
                            "part_size": finish - start + 1} for n, start, finish in spans],
            "statvfs": {"frsize": 4096, "blocks": (end - 1074790400 + 1) // 4096 - 16384}}


class RoleImageContractTests(unittest.TestCase):
    def managed_ssh_fixture(self, root):
        root = Path(root)
        for directory in ("etc/lab02", "etc/systemd/system/ssh.service.requires", "usr/lib/systemd/system"):
            (root / directory).mkdir(parents=True, exist_ok=True)
        (root / "usr/lib/systemd/system/ssh.socket").write_text("[Socket]\nListenStream=22\n")
        dependency = root / "etc/systemd/system/ssh.service.requires/ssh.socket"
        mask = root / "etc/systemd/system/ssh.socket"
        try:
            dependency.symlink_to("/usr/lib/systemd/system/ssh.socket")
            mask.symlink_to("/dev/null")
        except OSError as error:
            if os.name == "nt" and getattr(error, "winerror", None) == 1314:
                self.skipTest("Native symlink regression runs on Linux; Windows lacks symlink privilege")
            raise
        return dependency, mask

    def test_native_requires_mask_conflict_is_removed_without_unmasking_or_changing_units(self):
        namespace = {"__name__": "fixture"}
        exec(compile(config.managed_ssh_dependency_repair_script(), "managed-ssh-dependency-fix.py", "exec"), namespace)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); dependency, mask = self.managed_ssh_fixture(root)
            other = dependency.parent / "other.service"; other.write_text("keep another native dependency")
            vendor = root / "usr/lib/systemd/system/ssh.socket"; before = vendor.read_bytes()
            self.assertTrue(dependency.is_symlink()); self.assertEqual(os.readlink(mask), "/dev/null")
            record = namespace["repair"](root)
            self.assertFalse(dependency.is_symlink()); self.assertFalse(dependency.exists())
            self.assertEqual(os.readlink(mask), "/dev/null")
            self.assertEqual(vendor.read_bytes(), before); self.assertTrue(other.exists())
            self.assertEqual(record["original_target"], "/usr/lib/systemd/system/ssh.socket")
            self.assertEqual(json.loads((root / "etc/lab02/ssh-socket-dependency-repair.json").read_text()), record)

    def test_native_requires_fix_refuses_unknown_target_missing_link_or_unmasked_socket(self):
        namespace = {"__name__": "fixture"}
        exec(compile(config.managed_ssh_dependency_repair_script(), "managed-ssh-dependency-fix.py", "exec"), namespace)
        for alteration in ("unknown-target", "missing-link", "unmasked-socket"):
            with self.subTest(alteration=alteration), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); dependency, mask = self.managed_ssh_fixture(root)
                if alteration == "unknown-target":
                    dependency.unlink(); dependency.symlink_to("/unreviewed/unit")
                elif alteration == "missing-link":
                    dependency.unlink()
                else:
                    mask.unlink(); mask.symlink_to("/usr/lib/systemd/system/ssh.socket")
                with self.assertRaises(ValueError):
                    namespace["repair"](root)
                self.assertFalse((root / "etc/lab02/ssh-socket-dependency-repair.json").exists())
                if alteration != "missing-link":
                    self.assertTrue(dependency.is_symlink())

    def test_only_managed_role_seeds_receive_native_ssh_dependency_repair(self):
        for role in config.ROLES:
            seed = config.render_seed(plan(role), role, PUBLIC)
            self.assertEqual("managed-ssh-dependency-fix.py" in seed, role in ("edge", "dmz", "internal", "mtd"))

    def test_guestfish_layout_capture_uses_observed_device_to_mountpoint_map(self):
        layout = noble_layout()
        partitions = "\n".join("[%d] = {\n%s\n}" % (index, "\n".join(f"  {k}: {v}" for k, v in part.items()))
                               for index, part in enumerate(layout["partitions"]))
        sections = {"roots": "/dev/sda1", "mountpoints": "/dev/sda1: /\n/dev/sda16: /boot\n/dev/sda15: /boot/efi",
                    "partition_table": "gpt", "disk_bytes": str(layout["disk_bytes"]), "sector_bytes": "512",
                    "filesystem": "ext4", "partitions": partitions,
                    "statvfs": "frsize: 4096\nblocks: " + str(layout["statvfs"]["blocks"])}
        stdout = "\n".join(f"__LAB02_{name}__\n{value}" for name, value in sections.items()) + "\n"
        with patch.object(config.subprocess, "run", return_value=SimpleNamespace(stdout=stdout)) as run:
            captured = config.capture_root_layout("/new-overlay.qcow2.partial")
        self.assertEqual(captured["partitions"], layout["partitions"])
        self.assertTrue(config.plan_root_growth(captured)["needs_growth"])
        self.assertIn("--ro", run.call_args.args[0])
        self.assertIn("\nmountpoints\n", run.call_args.kwargs["input"])

    def test_virtual_disk_growth_does_not_count_as_root_filesystem_growth(self):
        before = noble_layout()
        measured = config.plan_root_growth(before)
        self.assertEqual(before["disk_bytes"], 12 * 1024**3)
        self.assertLess(measured["root_filesystem_bytes"], 3 * 1024**3)
        self.assertTrue(measured["needs_growth"])
        self.assertGreater(measured["target_partition_bytes"], 10 * 1024**3)
        after = noble_layout(expanded=True)
        config.verify_root_growth(before, after)
        after["statvfs"] = before["statvfs"]
        with self.assertRaisesRegex(ValueError, "incomplete"):
            config.verify_root_growth(before, after)

    def test_root_growth_rejects_unsupported_or_overlapping_layouts_and_boot_changes(self):
        cases = []
        layout = noble_layout(); layout["filesystem"] = "xfs"; cases.append(layout)
        layout = noble_layout(); layout["partition_table"] = "msdos"; cases.append(layout)
        layout = noble_layout(); layout["partitions"].reverse(); cases.append(layout)
        layout = noble_layout(); layout["partitions"][-1]["part_start"] = 1024; cases.append(layout)
        layout = noble_layout(); layout["statvfs"]["blocks"] = True; cases.append(layout)
        for layout in cases:
            with self.subTest(layout=layout), self.assertRaises(ValueError):
                config.plan_root_growth(layout)
        after = noble_layout(expanded=True)
        after["partitions"][0]["part_end"] -= 512
        after["partitions"][0]["part_size"] -= 512
        with self.assertRaisesRegex(ValueError, "boot partitions"):
            config.verify_root_growth(noble_layout(), after)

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
