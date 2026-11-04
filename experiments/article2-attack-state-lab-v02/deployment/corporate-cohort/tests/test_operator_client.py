"""Pure console/source fixtures. No connection, credential or live traffic use."""
from collections import deque
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import types
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parents[1]
specification = importlib.util.spec_from_file_location("cohort_operator_fixture", HERE / "operator_client.py")
operator = importlib.util.module_from_spec(specification);specification.loader.exec_module(operator)


def observations(principal, action, *, warmup=False):
    return [{"method": method, "route": route, "status": status, "elapsed_s": .01}
            for method, route, status in operator._operations(principal, action, warmup=warmup)]


class Channel:
    def __init__(self, principal="qa_tr", action="credential_probe"):
        self.principal, self.action = principal, action
        self.outgoing, self.incoming = [], deque()
        self.closed = False;self.ready = False;self.drained = False
        self.token = "a" * 32
    def sendall(self, raw):
        self.outgoing.append(raw)
        if b"__LAB02_COHORT_" in raw:
            self.start = re.search(rb"__LAB02_COHORT_[a-f0-9]{32}_BEGIN__", raw)[0].decode()
            self.end = re.search(rb"__LAB02_COHORT_[a-f0-9]{32}_END__", raw)[0].decode()
            prefix = "\n" + self.start + "\n"
            if self.action in {"route_probe", "credential_probe"}:
                ready = {"kind": "operator_control_not_observation", "status": "authenticated_phase_ready", "continuation": self.token,
                         "observations": observations(self.principal, self.action, warmup=True)}
                self.incoming.append((prefix + json.dumps(ready) + "\n").encode())
                self.ready = True
            else:self.finish(prefix=prefix)
        elif raw == ("CONTINUE " + self.token + "\n").encode():self.finish()
        elif raw.startswith(b"ABORT "):self.finish(failed=True)
    def finish(self, *, prefix="", failed=False):
        value = {"kind": "operator_control_not_observation", "status": "bounded_https_sequence_failed" if failed else "bounded_https_sequence_completed",
                 "observations": observations(self.principal, self.action, warmup=failed), "native_evidence": False}
        self.incoming.append((prefix + json.dumps(value) + "\n" + self.end + (":2\n" if failed else ":0\n")).encode())
    def recv_ready(self):return bool(self.incoming)
    def recv(self, maximum):
        raw = self.incoming.popleft()
        if self.end.encode() in raw:self.drained = True
        return raw


class Console(operator.CohortConsole):
    def _prepare_private_stdin(self):self.prepared = True


class OperatorClientTests(unittest.TestCase):
    def users(self):return {name: "fixture-private-" + name for name in operator.traffic.PRINCIPALS}

    def test_private_inventory_and_bad_actions_refuse_before_any_connection(self):
        args = types.SimpleNamespace(node=6)
        for users in ({}, {"alice": "fixture"}, {**self.users(), "extra": "fixture"}, {**self.users(), "qa_tr": "bad\nline"}):
            with patch.object(operator, "connect") as connect, self.assertRaises(operator.Refused):operator.stage(args, users)
            connect.assert_not_called()
        for principal, action in (("alice", "normal"), ("qa_tr", "shell"), ("qa_tr", "normal;echo fixture")):
            with patch.object(operator, "connect") as connect, self.assertRaises(operator.Refused):
                operator.run_case(args, principal, action, operator.source_sha256())
            connect.assert_not_called()

    def test_probe_requires_callback_and_exact_staged_source_pin(self):
        args = types.SimpleNamespace(node=6)
        for pin, callback in (("b" * 64, lambda _: {}), (operator.source_sha256(), None)):
            with patch.object(operator, "connect") as connect, self.assertRaises(operator.Refused):
                operator.run_case(args, "qa_tr", "route_probe", pin, on_ready=callback)
            connect.assert_not_called()

    def test_private_staging_waits_for_echo_history_ack_and_uses_chunked_stdin(self):
        channel = types.SimpleNamespace(sendall=lambda _: self.fail("fixed frame is intercepted"))
        console = operator.CohortConsole(channel)
        frames = []
        def frame(body, *, restore_echo=False):
            frames.append((body, restore_echo))
            if len(frames) == 1:return {"terminal_echo": False, "history_disabled": True}
            return {"status": "cohort_client_staged_not_executed", "node": 6, "uid": 1000,
                    "source_sha256": operator.source_sha256(), "credential_count": 6, "private_payload_in_receipt": False}
        with patch.object(console, "_fixed_frame", side_effect=frame):receipt = console.stage(self.users())
        self.assertIn("stty -echo; set +o history; unset HISTFILE", frames[0][0])
        self.assertTrue(frames[1][0].startswith("/usr/bin/python3 - <<'LAB02_COHORT_PRIVATE_STDIN_"))
        self.assertTrue(frames[1][1])
        self.assertTrue(all(len(line.encode()) < 3500 for line in frames[1][0].splitlines()))
        self.assertNotIn("fixture-private", json.dumps(receipt))
        self.assertNotIn("client.key", frames[1][0]);self.assertNotIn("lab02-normal", frames[1][0])
        self.assertNotIn("lab02-native-client", frames[1][0])

    def test_no_private_payload_is_sent_after_failed_echo_history_ack(self):
        console = operator.CohortConsole(types.SimpleNamespace())
        with patch.object(console, "_fixed_frame", return_value={"terminal_echo": True, "history_disabled": True}) as frame, self.assertRaises(operator.Refused):
            console.stage(self.users())
        self.assertEqual(frame.call_count, 1)

    def test_capture_completes_before_continue_same_framed_process(self):
        channel = Channel();console = Console(channel);called = []
        def capture(ready):
            self.assertTrue(channel.ready)
            self.assertFalse(any(line.startswith(b"CONTINUE") for line in channel.outgoing))
            self.assertEqual([row["status"] for row in ready["observations"]], [200, 200, 200])
            self.assertNotIn("continuation", ready)
            called.append(ready)
            return {"manifest_sha256": "b"*64, "reference_received_epoch": 1234.5, "ignored_private_extra": "must-not-export"}
        result = console.run_sequence("qa_tr", "credential_probe", operator.source_sha256(), on_ready=capture)
        self.assertEqual(len(called), 1)
        self.assertEqual(sum(b"__LAB02_COHORT_" in value for value in channel.outgoing), 1)
        self.assertEqual(channel.outgoing[-1], ("CONTINUE " + channel.token + "\n").encode())
        self.assertTrue(channel.drained)
        self.assertEqual([row["status"] for row in result["observations"]], [200]*3 + [401]*8)
        self.assertNotIn(channel.token, json.dumps(result));self.assertNotIn("must-not-export", json.dumps(result))
        self.assertTrue(all(len(line) < 3500 for value in channel.outgoing for line in value.splitlines()))
        self.assertIn(b"printf '\\n%s\\n'", channel.outgoing[0])

    def test_capture_exception_sends_abort_then_drains_end_without_control_c(self):
        channel = Channel();console = Console(channel)
        def capture(_):raise RuntimeError("secret-password-cookie-not-for-terminal")
        with self.assertRaisesRegex(operator.Refused, "aborted_and_drained") as caught:
            console.run_sequence("qa_tr", "credential_probe", operator.source_sha256(), on_ready=capture)
        self.assertTrue(channel.drained)
        self.assertEqual(channel.outgoing[-1], ("ABORT " + channel.token + "\n").encode())
        self.assertFalse(any(value.startswith(b"CONTINUE") or b"\x03" in value for value in channel.outgoing))
        self.assertNotIn("secret", str(caught.exception))

    def test_invalid_capture_receipt_cannot_continue_and_callback_is_bounded(self):
        for receipt in ({}, {"manifest_sha256": "b"*64, "reference_received_epoch": True}, {"manifest_sha256": "b"*64, "reference_received_epoch": float("inf")}):
            channel = Channel();console = Console(channel)
            with self.assertRaisesRegex(operator.Refused, "aborted_and_drained"):
                console.run_sequence("qa_tr", "credential_probe", operator.source_sha256(), on_ready=lambda _:receipt)
            self.assertTrue(channel.drained)
            self.assertFalse(any(value.startswith(b"CONTINUE") for value in channel.outgoing))
        channel = Channel();console = Console(channel)
        with patch.object(operator, "_capture", side_effect=operator.Refused("cohort_capture_callback_deadline")), self.assertRaisesRegex(operator.Refused, "aborted_and_drained"):
            console.run_sequence("qa_tr", "credential_probe", operator.source_sha256(), on_ready=lambda _:None)
        self.assertTrue(channel.drained)

    def test_normal_action_has_no_barrier_or_callback_and_retains_only_public_controls(self):
        channel = Channel("emp_te", "normal_retry");console = Console(channel)
        result = console.run_sequence("emp_te", "normal_retry", operator.source_sha256(), on_ready=lambda _: self.fail("unexpected callback"))
        self.assertEqual(len(channel.outgoing), 1);self.assertTrue(channel.drained)
        self.assertIsNone(result["authentication_capture"])
        self.assertEqual([row["status"] for row in result["observations"]], [200, 401, 200, 200])
        self.assertFalse(result["native_evidence"])

    def test_qemu_pid_start_ticks_change_refuses_before_loopback_console_open(self):
        args = types.SimpleNamespace(node=6)
        first = {"node": 6, "pid": 123, "start_ticks": 456, "serial": {"host": "127.0.0.1", "port": 43123}}
        changed = {**first, "start_ticks": 457}
        ssh = Mock()
        with patch.object(operator, "connect", return_value=ssh), patch.object(operator, "inventory", return_value=[]), patch.object(operator, "select_process", side_effect=[first, changed]), self.assertRaisesRegex(operator.Refused, "qemu_changed"):
            operator.stage(args, self.users(), expected_process=first)
        ssh.get_transport.assert_not_called();ssh.close.assert_called_once()
        ssh = Mock()
        with patch.object(operator, "connect", return_value=ssh), patch.object(operator, "inventory", return_value=[]), patch.object(operator, "select_process", return_value=first), self.assertRaisesRegex(operator.Refused, "qemu_identity_changed"):
            operator.stage(args, self.users(), expected_process=changed)
        ssh.get_transport.assert_not_called();ssh.close.assert_called_once()

    def test_wrong_node_cannot_stage_or_run_client(self):
        args = types.SimpleNamespace(node=7)
        with patch.object(operator, "connect") as connect, self.assertRaisesRegex(operator.Refused, "users_node_only"):
            operator.stage(args, self.users())
        connect.assert_not_called()

    def test_partial_terminal_json_waits_for_complete_line_before_parsing(self):
        class FragmentedChannel(Channel):
            def recv(inner, maximum):
                raw=inner.incoming.popleft()
                # A real serial/TCP read may stop anywhere within one JSON line.
                if b'{"kind"'in raw and len(raw)>150:
                    cut=raw.index(b'{"kind"')+24
                    inner.incoming.appendleft(raw[cut:])
                    return raw[:cut]
                if inner.end.encode()in raw:inner.drained=True
                return raw
        for action in("normal","credential_probe"):
            channel=FragmentedChannel("qa_tr",action);console=Console(channel)
            result=console.run_sequence("qa_tr",action,operator.source_sha256(),on_ready=lambda _:{"manifest_sha256":"b"*64,"reference_received_epoch":1234.5})
            self.assertEqual(result["status"],"cohort_sequence_completed")
            self.assertTrue(channel.drained)


if __name__ == "__main__":unittest.main()
