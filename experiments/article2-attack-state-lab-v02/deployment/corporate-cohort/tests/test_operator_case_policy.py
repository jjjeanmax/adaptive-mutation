"""Pure case-publication planner and SSH-boundary fixtures; no live policy use."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

HERE = Path(__file__).resolve().parents[1]
specification = importlib.util.spec_from_file_location("case_policy_fixture", HERE / "operator_case_policy.py")
operator = importlib.util.module_from_spec(specification);specification.loader.exec_module(operator)


class CasePolicyTests(unittest.TestCase):
    def registry(self, split="tr"):
        qa=hashlib.sha256(b"qa-cert").hexdigest();svc=hashlib.sha256(b"svc-cert").hexdigest()
        return SimpleNamespace(registry_sha256="e"*64,subjects={
            ("certificate_sha256",qa):{"principal_id":"qa_"+split,"principal_type":"tester"},
            ("certificate_sha256",svc):{"principal_id":"dmz_svc_"+split,"principal_type":"service"}}),qa,svc

    def test_only_exact_peer_and_dmz_outgoing_selection_change(self):
        for asset in("DMZ","INTERNAL"):
            old={"asset_id":asset,"uid":62020,"server_cert":"/old/server.crt","server_key":"/old/server.key",
                 "allowed_peers":[{"ip":"10.10.20.10"if asset=="DMZ"else"10.10.10.10","certificate_sha256":"a"*64}]}
            enrollment={"asset_id":asset,"issuer_id":"fixed","outgoing_credentials":[]}
            before=copy.deepcopy(old)
            new,context=operator.derive_policy(asset,old,enrollment,"b"*64,"c"*64)
            self.assertEqual(old,before)
            self.assertEqual({k:v for k,v in old.items()if k!="allowed_peers"},{k:v for k,v in new.items()if k!="allowed_peers"})
            self.assertEqual(len(new["allowed_peers"]),1)
            if asset=="INTERNAL":self.assertEqual(context["outgoing_credentials"],[])
            else:self.assertEqual(context["outgoing_credentials"][0]["private_key_path"],"/etc/lab02-native-context-v2/tls/active.key")

    def test_wrong_target_extra_peer_and_cross_split_subjects_refuse(self):
        with self.assertRaises(ValueError):operator.derive_policy("SOC",{}, {},"a"*64,"b"*64)
        old={"asset_id":"DMZ","allowed_peers":[{"ip":"10.10.20.10","certificate_sha256":"a"*64}]*2}
        with self.assertRaises(ValueError):operator.derive_policy("DMZ",old,{"asset_id":"DMZ"},"a"*64,"b"*64)
        registry,qa,svc=self.registry()
        operator.validate_subjects(registry,"tr",qa,svc)
        with self.assertRaises(ValueError):operator.validate_subjects(registry,"va",qa,svc)
        registry.subjects[("ldap_principal","foreign")]={"principal_id":"emp_te"}
        with self.assertRaises(ValueError):operator.validate_subjects(registry,"tr",qa,svc)

    def helper(self, fail=None, rollback_fail=None):
        events=[];clients=[]
        class Client:
            def connect(self,*args,**kwargs):pass
            def close(self):pass
            def get_transport(self):return self
            def open_channel(self,*args,**kwargs):return SimpleNamespace(close=lambda:None)
        def client(_):
            value=Client();clients.append(value);return value
        def execute(guest,argv,*,source,timeout):
            payload=json.loads(source);event=(payload["asset"],payload["phase"]);events.append(event)
            self.assertIsNone(payload["dmz_private_key"]if payload["asset"]=="INTERNAL"else None)
            self.assertEqual(argv[:5],["sudo","-n","/usr/bin/python3","-B","-c"])
            if event==fail or payload["phase"]=="restore"and payload["asset"]==rollback_fail:raise ValueError("private diagnostic must be suppressed")
            return {"phase":payload["phase"],"asset":payload["asset"]}
        return SimpleNamespace(ssh_client=client,GUEST_PINS=Path("fixture-public-pins"),KEY=Path("fixture-key-path"),execute=execute),events

    def run_fixture(self, *, fail=None, rollback_fail=None):
        helper,events=self.helper(fail,rollback_fail)
        registry,_,_=self.registry()
        worker=operator.worker_source()
        def pin(value):return hashlib.sha256(b"qa-cert"if value==b"qa-public"else b"svc-cert").hexdigest()
        with patch.object(operator,"worker_source",return_value=worker),patch.object(operator,"_helpers",return_value=helper),patch.object(operator,"source_pins",return_value=({"DMZ":{},"INTERNAL":{}},{"DMZ":{},"INTERNAL":{}})),patch.object(operator.authz_context,"verify_registry",return_value=registry)as verify,patch.object(operator,"certificate_pin",side_effect=pin):
            report=operator.switch_case(b"artificial-signed-input",str(uuid.uuid4()),"tr","fixture-issuer",b"fixture-public-key","a"*64,b"qa-public",b"svc-public",dmz_service_private_key=b"fixture-own-DMZ-key",initial_api_v1_stop=True)
        self.assertEqual(verify.call_args.kwargs,{"expected_issuer":"fixture-issuer","expected_public_key_sha256":"a"*64})
        return report,events

    def test_both_roles_quiesce_before_any_publication_or_start(self):
        report,events=self.run_fixture()
        self.assertTrue(report["success"])
        self.assertEqual(events,[("DMZ","prepare"),("INTERNAL","prepare"),("DMZ","quiesce"),("INTERNAL","quiesce"),
                                 ("DMZ","publish"),("INTERNAL","publish"),("INTERNAL","start"),("DMZ","start"),("DMZ","verify"),("INTERNAL","verify")])
        self.assertNotIn("fixture-own-DMZ-key",json.dumps(report))

    def test_partial_publication_rolls_back_both_and_never_reports_success(self):
        report,events=self.run_fixture(fail=("INTERNAL","publish"))
        self.assertFalse(report["success"])
        self.assertEqual(events[-6:],[("INTERNAL","quiesce"),("DMZ","quiesce"),("INTERNAL","restore"),("DMZ","restore"),("INTERNAL","resume"),("DMZ","resume")])
        self.assertFalse(any(phase=="start"for _,phase in events))
        self.assertNotIn("private diagnostic",json.dumps(report))

    def test_failed_rollback_is_explicit_and_backup_is_not_hidden_as_success(self):
        report,_=self.run_fixture(fail=("INTERNAL","start"),rollback_fail="DMZ")
        self.assertFalse(report["success"])
        self.assertEqual(report["roles"]["DMZ"]["rollback_restore"]["phase"],"rollback_failed_preserve_backup_no_success")
        self.assertEqual(report["rollback_status"],"rollback_incomplete_preserve_backups_no_success")

    def test_prepare_failure_does_not_stop_or_restart_any_listener(self):
        report,events=self.run_fixture(fail=("INTERNAL","prepare"))
        self.assertFalse(report["success"])
        self.assertEqual(events,[("DMZ","prepare"),("INTERNAL","prepare")])
        self.assertEqual(report["rollback_status"],"preflight_failed_no_services_stopped_backups_preserved")

    def test_invalid_signature_or_case_refuses_before_ssh(self):
        with patch.object(operator,"_helpers")as helpers,patch.object(operator.authz_context,"verify_registry",side_effect=ValueError("invalid signature")),self.assertRaises(ValueError):
            operator.switch_case(b"bad",str(uuid.uuid4()),"tr","issuer",b"public","a"*64,b"qa",b"svc")
        helpers.assert_not_called()

    def test_certificate_argument_cannot_carry_any_private_key_or_chain(self):
        for value in (b"-----BEGIN PRIVATE KEY-----\nfixture",b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nfixture",b"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"*2):
            with self.assertRaises(ValueError):operator.certificate_pin(value)
        with patch.object(operator,"_helpers")as helpers,self.assertRaises(ValueError):
            operator.switch_case(b"bad","../../bad","tr","issuer",b"public","a"*64,b"qa",b"svc")
        helpers.assert_not_called()

    def test_worker_source_parses_and_contains_no_enable_audit_or_network_actions(self):
        source=operator.worker_source();ast.parse(source)
        self.assertNotIn('"enable"',source);self.assertNotIn('"restart"',source)
        self.assertNotIn("auditctl",source);self.assertNotIn("nft",source)
        self.assertIn('state["TasksCurrent"]!="1"',source)
        self.assertIn('row[3]=="01"',source)
        self.assertIn('os.replace(temporary,path)',source)

    def test_live_v1_pins_come_from_reviewed_install_and_service_only_update(self):
        matrix,history=operator.approved_v1_live_pins()
        self.assertEqual(set(matrix),{"contract.py","service.py","evidence.py"})
        self.assertEqual(matrix["evidence.py"],"e6dcc065b37c256f804095269d586a827cfd59e480ebd072c1a31c3a56df8cfb")
        self.assertTrue(matrix["service.py"].startswith("d8c1"))
        self.assertEqual(set(history),{"initial_install","service_only_update"})
        sources,_=operator.source_pins()
        for asset in("DMZ","INTERNAL"):
            self.assertEqual(sources[asset]["/opt/lab02/native-state-sensor"],matrix)
        offline=hashlib.sha256((HERE.parent/"native-state-sensor/evidence.py").read_bytes().replace(b"\r\n",b"\n")).hexdigest()
        self.assertNotEqual(matrix["evidence.py"],offline)
        with self.assertRaisesRegex(ValueError,"differently staged"):
            operator.validate_live_native_files({**matrix,"evidence.py":offline})
        with self.assertRaisesRegex(ValueError,"unknown"):
            operator.validate_live_native_files({**matrix,"service.py":"f"*64})

    def test_unreviewed_deployment_receipt_cannot_change_approved_live_pins(self):
        _,history=operator.approved_v1_live_pins()
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/"changed-update.json"
            raw=Path(history["service_only_update"]["path"]).read_bytes()
            path.write_bytes(raw.replace(b"d8c1b1377c9bf086ecafc51559cc48019599b8db721df4d7b152cd2e091c3cef",b"f"*64))
            with self.assertRaisesRegex(ValueError,"unreviewed_native_live_source_history"):
                operator.approved_v1_live_pins(service_path=path)

    def test_legacy_ca_custody_matches_actual_original_installer_not_private_config(self):
        path=HERE.parent/"native-state-sensor/install_guest.py"
        spec=importlib.util.spec_from_file_location("case_legacy_installer_custody_fixture",path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        installed=module.specifications("DMZ")
        for path in("/etc/lab02-native/ca.crt","/etc/lab02-native/config.json"):
            mode,gid=operator.legacy_custody(path)
            self.assertEqual((gid,mode),installed[path.lstrip("/")])
        self.assertEqual(operator.legacy_custody("/etc/lab02-native/ca.crt"),(0o644,0))
        with self.assertRaises(ValueError):operator.legacy_custody("/etc/lab02-native/server.key")

    def test_collector_only_update_pins_exact_new_version_and_refuses_unknown_producer(self):
        receipt=json.loads(operator.COLLECTOR_UPDATE_RECEIPT.read_bytes());pins=receipt["old_source_pins"]["producer_sources"]
        self.assertEqual(operator.approved_collector_update(pins),operator.POSIX_COLLECTOR_SHA)
        sources,_=operator.source_pins()
        self.assertEqual(sources["INTERNAL"]["/opt/lab02-services-v2/release-v2"]["capture_observations_v2.py"],operator.POSIX_COLLECTOR_SHA)
        with self.assertRaisesRegex(ValueError,"unknown source or producer"):
            operator.approved_collector_update({**pins,"wrapper":"f"*64})
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/"changed-collector-receipt.json"
            path.write_bytes(operator.COLLECTOR_UPDATE_RECEIPT.read_bytes().replace(operator.POSIX_COLLECTOR_SHA.encode(),b"f"*64))
            with self.assertRaisesRegex(ValueError,"unreviewed collector-only"):
                operator.approved_collector_update(pins,receipt_path=path)


if __name__=="__main__":unittest.main()
