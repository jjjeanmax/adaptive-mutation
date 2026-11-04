"""Failure-boundary fixtures only; never contacts EVE or modifies an image."""
import ast
import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import shlex
from types import SimpleNamespace
import unittest
import zlib
from unittest import mock

import operator_console as controller
import operator_contract as contract
import stage_users_offline as staging


def process(node=6, port=47193):
    runtime = f"{contract.RUNTIME_ROOT}/{node}"
    return {"pid": 91001, "start_ticks": 123456,
            "root": runtime, "cwd": runtime, "exe": runtime + contract.QEMU,
            "netns": "net:[4026531840]", "host_netns": "net:[4026531840]",
            "argv": [contract.QEMU, "-serial", f"telnet:127.0.0.1:{port},server,nowait",
                     "-device", "virtio-net-pci,netdev=net0,mac=" + contract.TARGETS[node]["mac"]],
            "listeners": [{"host": "127.0.0.1", "port": port}]}


class OperatorBoundaryTests(unittest.TestCase):
    def test_exercise_commands_embed_only_reviewed_source_and_fit_canonical_tty_line(self):
        commands=controller.exercise_commands()
        self.assertEqual(set(commands),set(contract.EXERCISE_MODES))
        expected=(Path(__file__).resolve().parents[1]/'corporate-services/exercise_client.py').read_bytes().replace(b'\r\n',b'\n')
        self.assertEqual(contract.digest(expected),contract.EXERCISE_CLIENT_SHA256)
        for mode,command in commands.items():
            tokens=shlex.split(command);self.assertEqual(tokens[-2:],['--mode',mode]);self.assertLessEqual(len(command),3400)
            program=tokens[tokens.index('-c')+1]
            tree=ast.parse(program)
            encoded=next(node.args[0].value for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and node.func.attr=='b64decode')
            self.assertEqual(zlib.decompress(base64.b64decode(encoded,validate=True)),expected)
        with mock.patch.object(controller,'EXERCISE_CLIENT_SHA256','0'*64):
            with self.assertRaisesRegex(contract.Refused,'source_changed'):controller.exercise_commands()

    def test_exercise_node_mode_and_username_are_checked_before_connection(self):
        for node,username,mode in ((7,'alice','normal'),(6,'bob','normal'),(6,'alice','normal; id')):
            args=SimpleNamespace(action='exercise',node=node,username=username,mode=mode)
            with mock.patch.object(controller,'connect') as connect:
                with self.assertRaises(contract.Refused):controller.run(args)
                connect.assert_not_called()

    def test_console_only_accepts_exact_reviewed_exercise_command_and_nonce_frame_fits_tty(self):
        for mode,command in controller.exercise_commands().items():
            observations=[{'method':method,'route':route,'status':status,'elapsed_s':.1} for method,route,status in contract.exercise_operations(mode)]
            result={'status':'bounded_https_sequence_completed','observations':observations}
            channel=mock.Mock();console=controller.Console(channel)
            with mock.patch.object(console,'read_until',return_value=(json.dumps(result),0)):
                self.assertEqual(console.execute(command,35),result)
            self.assertLess(len(channel.sendall.call_args.args[0]),4096)
            channel=mock.Mock();console=controller.Console(channel)
            with self.assertRaisesRegex(contract.Refused,'not_allowlisted'):console.execute(command+'; id',35)
            channel.sendall.assert_not_called()

    def test_exercise_result_rejects_wrong_counts_routes_statuses_private_fields_and_nan(self):
        for mode in contract.EXERCISE_MODES:
            value={'status':'bounded_https_sequence_completed','observations':[{'method':method,'route':route,'status':status,'elapsed_s':.1} for method,route,status in contract.exercise_operations(mode)]}
            self.assertEqual(contract.validate_exercise_result(value,mode),value)
            for field,item in (('cookie','private'),('password','private'),('response_body','private'),('elapsed_s',float('nan')),('status',500),('route','https://other.example')):
                invalid=copy.deepcopy(value);invalid['observations'][0][field]=item
                with self.assertRaises(contract.Refused):contract.validate_exercise_result(invalid,mode)
            invalid=copy.deepcopy(value);invalid['observations'].append(invalid['observations'][0])
            with self.assertRaises(contract.Refused):contract.validate_exercise_result(invalid,mode)

    def test_exercise_uses_existing_identity_and_process_guards_and_returns_control_only(self):
        args=SimpleNamespace(action='exercise',node=6,username='alice',mode='normal_retry')
        identity={'hostname':'USERS-QA','user':'lab02','uid':1000,'interfaces':[
            {'ifname':'lo'}, {'ifname':'eth0','address':contract.TARGETS[6]['mac'],
                'addr_info':[{'family':'inet','local':contract.TARGETS[6]['address']}]}]}
        result={'status':'bounded_https_sequence_completed','observations':[{'method':method,'route':route,'status':status,'elapsed_s':.1} for method,route,status in contract.exercise_operations(args.mode)]}
        ssh=mock.Mock();channel=mock.Mock();ssh.get_transport.return_value.open_channel.return_value=channel
        console=mock.Mock();console.execute.side_effect=[identity,result]
        with mock.patch.object(controller,'connect',return_value=ssh), \
                mock.patch.object(controller,'inventory',return_value=[process()]), \
                mock.patch.object(controller,'Console',return_value=console):
            value=controller.run(args)
        self.assertEqual(value['kind'],'operator_control_not_observation')
        self.assertEqual(value['exercise_mode'],args.mode)
        self.assertEqual(value['transactions'],result)
        self.assertEqual(value['exercise_source_sha256'],contract.EXERCISE_CLIENT_SHA256)
        self.assertEqual(console.execute.call_count,2)
        channel.close.assert_called_once();ssh.close.assert_called_once()
        changed=process();changed['start_ticks']+=1
        with mock.patch.object(controller,'connect',return_value=ssh), \
                mock.patch.object(controller,'inventory',side_effect=[[process()],[changed]]):
            with self.assertRaisesRegex(contract.Refused,'qemu_changed'):controller.run(args)
    def test_port_is_discovered_not_calculated_and_only_existing_actor_nodes_qualify(self):
        for node, port in ((6, 47193), (7, 53871)):
            selected = contract.select_process([process(node, port)], node)
            self.assertEqual(selected["serial"], {"host": "127.0.0.1", "port": port})
            self.assertEqual(selected["node"], node)
        with self.assertRaises(contract.Refused):contract.validate_process(process(), 1)

    def test_private_namespace_owned_loopback_socket_cannot_authorize_host_loopback_connection(self):
        for value in (None, "", "net:[4026532851]", "net:[]"):
            bad = process()
            bad["netns"] = value
            with self.assertRaisesRegex(contract.Refused, "outside_host_network_namespace"):
                contract.select_process([bad], 6)

    def test_wrong_runtime_mac_extra_nic_or_listener_fails_closed(self):
        for change in ("lab", "node", "mac", "extra_nic", "wildcard", "other_listener", "missing_serial"):
            with self.subTest(change=change):
                value = process()
                if change == "lab":value["root"] = value["root"].replace(contract.LAB_UUID, "00000000-0000-4000-8000-000000000001")
                elif change == "node":value["cwd"] = f"{contract.RUNTIME_ROOT}/7"
                elif change == "mac":value["argv"][-1] = value["argv"][-1].replace("02:02:00", "02:01:00")
                elif change == "extra_nic":value["argv"] += ["-device", "virtio-net-pci,mac=52:54:20:02:02:01"]
                elif change == "wildcard":value["argv"][2] = value["argv"][2].replace("127.0.0.1", "0.0.0.0")
                elif change == "other_listener":value["listeners"].append({"host": "0.0.0.0", "port": 47193})
                elif change == "missing_serial":value["argv"] = value["argv"][:1] + value["argv"][3:]
                with self.assertRaises(contract.Refused):contract.validate_process(value, 6)

    def test_explicit_telnet_chardev_is_accepted_without_opening_a_port(self):
        value = process()
        value["argv"][1:3] = ["-chardev", "socket,id=serial0,host=127.0.0.1,port=47193,server=on,wait=off,telnet=on",
                                "-serial", "chardev:serial0"]
        self.assertEqual(contract.validate_process(value, 6)["serial"]["port"], 47193)

    def test_reviewed_serial_assignments_pass_the_existing_guard_only_with_actual_owned_socket(self):
        plan = json.loads(Path(__file__).with_name("operator-serial-plan.json").read_text())
        self.assertEqual(plan["status"], "reviewed_plan_not_boot_verified")
        self.assertEqual(plan["lab_uuid"], contract.LAB_UUID)
        self.assertEqual(plan["qemu"], contract.QEMU)
        self.assertEqual(plan["console"], "vnc")
        self.assertIs(plan["host_firewall_changes"], False)
        self.assertIs(plan["guest_nic_changes"], False)
        self.assertEqual([(a["node"], a["port"]) for a in plan["assignments"]], [(6, 43123), (7, 43137)])
        for assignment in plan["assignments"]:
            with self.subTest(node=assignment["node"]):
                node, port = assignment["node"], assignment["port"]
                self.assertEqual(assignment["hostname"], contract.TARGETS[node]["hostname"])
                self.assertEqual(assignment["host"], "127.0.0.1")
                value = process(node, port)
                value["argv"][1:3] = ["-vnc", ":99"]
                extra = shlex.split(assignment["append_options"])
                self.assertEqual(extra, ["-chardev", "socket,id=" + assignment["chardev_id"] +
                    f",host=127.0.0.1,port={port},server=on,wait=off,telnet=on",
                    "-serial", "chardev:" + assignment["chardev_id"]])
                value["argv"] += extra
                # Existing VNC exposure is separate from the serial endpoint;
                # it must not be reported as fixed by this provisioning plan.
                value["listeners"].append({"host": "0.0.0.0", "port": 5999})
                self.assertEqual(contract.validate_process(value, node)["serial"],
                                 {"host": "127.0.0.1", "port": port})
                for changed_listeners in ([], [{"host": "0.0.0.0", "port": port}],
                                          [{"host": "::", "port": port}]):
                    invalid = copy.deepcopy(value)
                    invalid["listeners"] = changed_listeners
                    with self.assertRaises(contract.Refused):contract.validate_process(invalid, node)
                invalid = copy.deepcopy(value)
                invalid["argv"] += extra
                with self.assertRaises(contract.Refused):contract.validate_process(invalid, node)

    def test_process_reuse_is_refused_before_console_connection(self):
        first, changed = process(), process()
        changed["start_ticks"] += 1
        ssh = mock.Mock()
        args = SimpleNamespace(action="health", node=6, username="alice")
        with mock.patch.object(controller, "connect", return_value=ssh), \
                mock.patch.object(controller, "inventory", side_effect=[[first], [changed]]):
            with self.assertRaisesRegex(contract.Refused, "qemu_changed"):
                controller.run(args)
        ssh.get_transport.assert_not_called()
        ssh.close.assert_called_once()

    def test_raw_proc_cmdline_is_split_on_nul_not_literal_backslash_zero(self):
        tree = ast.parse(controller.REMOTE_INVENTORY)
        delimiters = [node.args[0].value for node in ast.walk(tree)
                      if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                      and isinstance(node.func.value, ast.Name) and node.func.value.id == "raw"
                      and node.func.attr == "split" and node.args and isinstance(node.args[0], ast.Constant)]
        self.assertEqual(delimiters, [b"\0"])

    def test_arbitrary_console_command_and_overlong_deadline_are_refused_without_sending(self):
        channel = mock.Mock()
        console = controller.Console(channel)
        with self.assertRaisesRegex(contract.Refused, "not_allowlisted"):
            console.execute("cat /home/lab02/.config/lab02-normal/users.json", 10)
        allowed = "/usr/bin/python3 -c " + shlex.quote(controller.IDENTITY_PROGRAM)
        with self.assertRaisesRegex(contract.Refused, "deadline_limit"):
            console.execute(allowed, 3600)
        channel.sendall.assert_not_called()

    def test_poweroff_cannot_bypass_process_reuse_or_expand_command_scope(self):
        first, changed = process(), process()
        changed["start_ticks"] += 1
        ssh = mock.Mock()
        args = SimpleNamespace(action="poweroff", node=6, username="alice")
        with mock.patch.object(controller, "connect", return_value=ssh), \
                mock.patch.object(controller, "inventory", side_effect=[[first], [changed]]):
            with self.assertRaisesRegex(contract.Refused, "qemu_changed"):
                controller.run(args)
        ssh.get_transport.assert_not_called()
        channel = mock.Mock()
        console = controller.Console(channel)
        for altered in (controller.POWEROFF_COMMAND + "; id", "/sbin/poweroff",
                        controller.POWEROFF_COMMAND.replace("--on-active=3s", "--on-active=0s")):
            with self.assertRaisesRegex(contract.Refused, "not_allowlisted"):
                console.execute(altered, 10)
        channel.sendall.assert_not_called()

    def test_telnet_negotiation_is_removed_from_shell_payload_across_chunks(self):
        decoder = controller.TelnetDecoder()
        self.assertEqual(decoder.feed(b"ready\xff"), (b"ready", b""))
        self.assertEqual(decoder.feed(bytes((251, 1)) + b"\r\n"), (b"\r\n", bytes((255, 254, 1))))
        self.assertEqual(decoder.feed(bytes((255, 250, 24, 0, 255, 240)) + b"ok"), (b"ok", b""))

    def test_standard_colored_shell_prompt_does_not_require_disabling_terminal_auth(self):
        text = "\x1b]0;lab02@USERS-QA:~\x07\x1b[01;32mlab02@USERS-QA\x1b[00m:~$ "
        self.assertEqual(controller.ANSI.sub("", text), "lab02@USERS-QA:~$ ")

    def test_normal_result_never_accepts_extra_response_or_credential_fields(self):
        value = {"status": "three_https_transactions_completed", "observations": [
            {"method": method, "route": route, "status": 200, "elapsed_s": 0.1}
            for method, route in (("GET", "/api/session"), ("POST", "/api/login"), ("GET", "/api/items"))]}
        self.assertEqual(contract.validate_normal_result(value), value)
        for field, data in (("cookie", "private"), ("password", "private"), ("response_body", {"owner": "alice"})):
            bad = copy.deepcopy(value);bad["observations"][0][field] = data
            with self.assertRaises(contract.Refused):contract.validate_normal_result(bad)
        bad = copy.deepcopy(value);bad["observations"][0]["elapsed_s"] = float("nan")
        with self.assertRaises(contract.Refused):contract.validate_normal_result(bad)

    def test_only_selected_normal_user_secret_is_in_stage_payload(self):
        credentials = {"alice": "A" * 32, "bob": "B" * 32}
        self.assertEqual(contract.subset_credentials(credentials, "alice"), {"alice": "A" * 32})
        for bad in ({**credentials, "scenario": "normal"}, {"alice": "A" * 32}, {**credentials, "admin": "X" * 32}):
            with self.assertRaises(contract.Refused):contract.subset_credentials(bad, "alice")
        script = staging.guest_install_program("alice", True)
        compile(script, "generated-guest-install", "exec")
        self.assertNotIn("A" * 32, script)
        self.assertNotIn("ca.key", script)
        self.assertNotIn("bob", script)

    def test_only_users_mutable_runtime_and_exact_backing_chain_are_eligible(self):
        runtime = f"{contract.RUNTIME_ROOT}/6"
        chain = [{"filename": name, "format": "qcow2"}
                 for name in (runtime + "/virtioa.qcow2", *contract.USERS_CHAIN)]
        contract.validate_users_chain(chain, runtime)
        for changed_runtime in (f"{contract.RUNTIME_ROOT}/7", "/opt/unetlab/addons/qemu/linux-lab02-users"):
            with self.assertRaises(contract.Refused):contract.validate_users_chain(chain, changed_runtime)
        bad = copy.deepcopy(chain);bad[1]["filename"] = "/opt/unetlab/addons/qemu/linux-lab02-internal-v3/virtioa.qcow2"
        with self.assertRaises(contract.Refused):contract.validate_users_chain(bad, runtime)

    def test_source_normal_client_is_the_enrolled_revision(self):
        path = Path(__file__).resolve().parents[1] / "corporate-services/normal_client.py"
        self.assertEqual(contract.digest(path.read_bytes().replace(b"\r\n", b"\n")), contract.NORMAL_CLIENT_SHA256)

    def test_transport_exception_text_is_not_printed(self):
        output = io.StringIO()
        argv = ["operator_console.py", "health", "--node", "6", "--known-hosts", "private-known-hosts"]
        with mock.patch("sys.argv", argv), mock.patch.object(controller, "run", side_effect=RuntimeError("SECRET_SHOULD_NOT_BE_PRINTED")), contextlib.redirect_stdout(output):
            self.assertEqual(controller.main(), 2)
        self.assertNotIn("SECRET_SHOULD_NOT_BE_PRINTED", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["reason"], "RuntimeError")


if __name__ == "__main__":
    unittest.main()
