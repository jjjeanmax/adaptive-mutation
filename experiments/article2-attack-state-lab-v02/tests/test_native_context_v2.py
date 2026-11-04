"""Signed v2 native fixtures: no live services, actor, CA or production issuer."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "deployment/native-state-sensor-v2"
sys.path.insert(0, str(SOURCE))
import native_v2_contract as c
import native_v2_context as ctx
import native_v2_producer as producer
import authz_context
from authorization_evidence import admit_authorization_windows
import test_native_state_sensor as old

spec = importlib.util.spec_from_file_location("test_native_v2_prepare", SOURCE / "prepare_windows.py")
prepare = importlib.util.module_from_spec(spec); spec.loader.exec_module(prepare)

T, QA, SVC = old.T, old.PIN, "f"*64


def encoded(value):return c.canonical(value) + b"\n"


class NativeAuthorizationV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(); cls.root = Path(cls.temporary.name)
        cls.openssl = authz_context._openssl(None)
        def run(args):subprocess.run([cls.openssl, *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        run(["genpkey", "-algorithm", "ED25519", "-out", str(cls.root/"test-issuer.key")])
        run(["pkey", "-in", str(cls.root/"test-issuer.key"), "-pubout", "-out", str(cls.root/"issuer.pub")])
        cls.public = (cls.root/"issuer.pub").read_bytes(); cls.pin = c.sha(cls.public)

    @classmethod
    def tearDownClass(cls):cls.temporary.cleanup()

    def signed(self, *, approved=True):
        scopes = [("DMZ", "open_session")]
        if approved:scopes += [("DMZ", "inventory"), ("DMZ", "remote_inventory"), ("DMZ", "read_fixture"), ("INTERNAL", "open_session"), ("INTERNAL", "inventory")]
        payload = {"schema_version": 1, "registry_id": "opaque-policy", "issuer_id": "lab02-change-authority", "issued_epoch": T-2,
            "subjects": [{"kind": "certificate_sha256", "identifier": QA, "principal_id": "qa_tr", "principal_type": "tester", "allowlisted": True},
                         {"kind": "certificate_sha256", "identifier": SVC, "principal_id": "dmz_svc_tr", "principal_type": "service", "allowlisted": True}],
            "tickets": [{"ticket_id": "opaque-qa-permit", "issuer_id": "lab02-change-authority", "principal_id": "qa_tr", "valid_from_epoch": T-1,
                         "valid_until_epoch": T+5, "status": "approved", "scopes": [{"asset_id": a, "operation": o, "route": None, "method": None} for a,o in scopes]},
                        {"ticket_id": "opaque-svc-permit", "issuer_id": "lab02-change-authority", "principal_id": "dmz_svc_tr", "valid_from_epoch": T-1,
                         "valid_until_epoch": T+5, "status": "approved", "scopes": [{"asset_id": "INTERNAL", "operation": o, "route": None, "method": None} for o in ("open_session","inventory")]}]}
        (self.root/"message").write_bytes(authz_context.canonical_payload(payload))
        subprocess.run([self.openssl,"pkeyutl","-sign","-rawin","-inkey",str(self.root/"test-issuer.key"),"-in",str(self.root/"message"),"-out",str(self.root/"sig")],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        return encoded({"payload":payload,"signature_base64":base64.b64encode((self.root/"sig").read_bytes()).decode()})

    def profile(self):
        result = json.loads((ROOT/"config/enterprise_profile_r07.json").read_text())
        for sensor in result["native_outcome_evidence"]["sensors"].values():sensor["execution_units"] = [c.UNIT]
        result["collection_outcome_contract"] = {"schema_version":1,"mode":"audited_local_collection","claim":"collection_only_no_remote_completion"}
        result["native_authorization_contract"] = {"schema_version":1,"mode":authz_context.DUAL_USE_MODE,"issuer_id":"lab02-change-authority","public_key_sha256":self.pin}
        return result

    def fixture(self, asset, registry_raw, *, received=None):
        internal = asset == "INTERNAL"; pid = 223 if internal else 123; boot = "e"*32 if internal else old.BOOT
        sid = "d"*64 if internal else old.SESSION; peer = SVC if internal else QA
        port = 51000 if internal else 50000
        enrollment = {"schema_version":2,"asset_id":asset,"issuer_id":"lab02-change-authority","public_key_sha256":self.pin,
            "registry_path":str(c.REGISTRY),"public_key_path":str(c.PUBLIC_KEY),"outgoing_credentials":[] if internal else [
                {"peer_certificate_sha256":QA,"certificate_sha256":SVC,"certificate_path":str(c.CONTEXT_ROOT/"tls/svc.crt"),"private_key_path":str(c.CONTEXT_ROOT/"tls/svc.key")}]}
        registry = authz_context.verify_registry(registry_raw,self.public,expected_issuer="lab02-change-authority",expected_public_key_sha256=self.pin)
        def record(op, delta, **extra):
            row=old.record(op,delta,asset=asset,**extra);native=json.loads(row["MESSAGE"])
            native.update(pid=pid,boot_id=boot,session_id=sid,start_ticks=100004 if internal else 100000)
            native["process_ref"]=f'{pid}:{native["start_ticks"]}'
            native["socket"]["client"][1]=port
            row.update(_PID=str(pid),_BOOT_ID=boot,_SYSTEMD_UNIT=c.UNIT,SYSLOG_IDENTIFIER=c.IDENTIFIER)
            return row,native
        incoming={"client":["10.10.10.10" if internal else "10.10.20.10",port],"server":[c.ASSETS[asset],9443]}
        cid=old.native_contract.connection_id(tuple(incoming["client"]),tuple(incoming["server"]))
        values=[record("authentication",.05 if internal else .01,peer_certificate_sha256=peer,tls_version="TLSv1.3"),
                record("execution_context",.051 if internal else .02),record("session_open",.052 if internal else .023,connection_id=cid,auth_session_id=sid),
                record("discovery_action",.06 if internal else .03,discovery="uname",inventory={"system":"Linux"},
                       started_epoch=T+(.058 if internal else .024),completed_epoch=T+(.059 if internal else .026),
                       started_monotonic_ns=1,completed_monotonic_ns=2)]
        if not internal:
            remote={"client":["10.10.10.10",51000],"server":["10.10.30.10",9443]}
            values += [record("remote_connection",.04,remote_socket=remote,connection_id=old.native_contract.connection_id(tuple(remote["client"]),tuple(remote["server"])),
                auth_session_id="d"*64,target_asset_id="INTERNAL",connect_started_epoch=T+.036,connect_completed_epoch=T+.04),
                record("fixture_read",.08,fixture={"path":"/srv/lab02-native/fixture.bin","device":2049,"inode":99,"fd":8,"bytes_read":42,"sha256":old.SHA},
                    started_epoch=T+.075,completed_epoch=T+.077,started_monotonic_ns=1,completed_monotonic_ns=2),
                record("response_queued",.081,application_bytes_queued=100,transport_delivery_proven=False)]
        envelopes=[];emitter=producer.ContextEmitter(enrollment,registry,sender=envelopes.append)
        rows=[]
        for row,native in values:
            if native["operation"]=="remote_connection":emitter.selected_outgoing[emitter.session_key(native)]=SVC
            emitter.emit(native);row["MESSAGE"]=json.dumps(envelopes[-1]);rows.append(row)
        accepted=old.syscall(4,288,-65,pid=200 if internal else 100,exit=7,
            records=[("SOCKADDR","saddr="+("0200c7380a0a0a0a" if internal else "0200c3500a0a140a")+"0000000000000000")])
        executed=old.syscall(10,59,.041 if internal else 0,pid=pid,records=[("EXECVE",f'argc=5 a0="{old.PYTHON}" a1="/opt/lab02/native-state-sensor-v2/service.py" a2="worker" a3="--fd" a4="7"')])
        if internal:executed=[line.replace("ppid=100", "ppid=200") for line in executed]
        audit=accepted+executed+old.syscall(20,63,.058 if internal else .025,pid=pid)
        if not internal:
            audit+=old.syscall(21,42,.039,pid=pid,records=[("SOCKADDR","saddr=020024e30a0a1e0a0000000000000000")])
            audit+=old.syscall(22,257,.075,pid=pid,exit=8,records=[("PATH",'name="/srv/lab02-native/fixture.bin" inode=99 dev=08:01')])
            audit+=old.syscall(23,0,.076,pid=pid,exit=42,extra="a0=8")
        native_enrollment=old.enrollment(asset);native_enrollment["allowed_peers"][0]["certificate_sha256"]=peer
        files={"journal.jsonl":b"".join(encoded(row) for row in rows),"audit.log":("\n".join(audit)+"\n").encode(),
            "native-enrollment.json":encoded(native_enrollment),"signed-registry.json":registry_raw,"issuer.pub":self.public,"context-enrollment.json":encoded(enrollment)}
        def meta(name,path):return {"path":str(path),"uid":0,"gid":old.UID,"mode":0o640,"device":1,"inode":2,"bytes":len(files[name]),"sha256":c.sha(files[name])}
        custody={"context_enrollment":meta("context-enrollment.json",c.CONFIG),"signed_registry":meta("signed-registry.json",c.REGISTRY),"issuer_public_key":meta("issuer.pub",c.PUBLIC_KEY)}
        manifest={"schema_version":2,"kind":ctx.CAPTURE_KIND,"native_unit":c.UNIT,"journal_identifier":c.IDENTIFIER,"asset_id":asset,"boot_id":boot,
            "native_start_epoch":T-.1,"native_end_epoch":T+.2,"native_start_monotonic_ns":1,"native_end_monotonic_ns":300000001,
            "audit_device":1,"audit_inode":3,"audit_start_offset":1000,"audit_end_offset":1000+len(files["audit.log"]),
            "audit_initial_status":{"enabled":"1","lost":"0","backlog":"0"},"audit_final_status":{"enabled":"1","lost":"0","backlog":"0"},
            "registry_reference":c.registry_reference(registry),"protected_custody_before":custody,"protected_custody_after":custody,
            "artifacts":[{"path":name,"sha256":c.sha(raw),"bytes":len(raw)} for name,raw in files.items()]}
        files["capture.json"]=encoded(manifest)
        calibration=old.calibration(asset);calibration.update(boot_id=boot,valid_raw_start_epoch=T-.1,valid_raw_end_epoch=T+.2)
        calibration["samples"]=[{"native_epoch":epoch,"reference_before_epoch":epoch+1.499,"reference_after_epoch":epoch+1.501} for epoch in (T-.2,T+.3)]
        received=T+(2.2 if internal else 2) if received is None else received
        receipt={"schema_version":2,"asset_id":asset,"raw_manifest_sha256":c.sha(files["capture.json"]),"reference_before_epoch":T+1.9,
            "reference_received_epoch":received,"metadata_reference_received_epoch":T+1.91,"qpc_duration_ns":100,
            "receipt_kind":"first_complete_operator_raw_authorization_acquisition_v2","not_controller_response_or_capture_end":True,
            "files":{name:{"reference_before_epoch":T+1.92,"reference_received_epoch":T+1.93,"qpc_duration_ns":1,"sha256":c.sha(raw),"bytes":len(raw)} for name,raw in files.items()}}
        return files,encoded(calibration),encoded(receipt)

    def observed(self,asset,registry,**kw):
        return ctx.read_source(*self.fixture(asset,registry,**kw),self.profile(),T)

    def select_fixture(self, asset, registry, operations):
        files, clock, receipt = self.fixture(asset, registry)
        rows = [json.loads(line) for line in files["journal.jsonl"].split(b"\n") if line]
        files["journal.jsonl"] = b"".join(encoded(row) for row in rows
            if json.loads(row["MESSAGE"])["native"]["operation"] in operations)
        if not operations:files["audit.log"] = b""
        manifest = json.loads(files["capture.json"])
        manifest["audit_end_offset"] = manifest["audit_start_offset"] + len(files["audit.log"])
        for item in manifest["artifacts"]:
            item.update(sha256=c.sha(files[item["path"]]), bytes=len(files[item["path"]]))
        files["capture.json"] = encoded(manifest)
        row = json.loads(receipt); row["raw_manifest_sha256"] = c.sha(files["capture.json"])
        for name, item in row["files"].items():item.update(sha256=c.sha(files[name]), bytes=len(files[name]))
        return files, clock, encoded(row)

    def write_index(self, root, sources):
        profile_path = root / "profile-input.json"; profile_raw = encoded(self.profile()); profile_path.write_bytes(profile_raw)
        descriptors = []
        for asset, (files, clock, receipt) in sources.items():
            folder = root / asset.lower(); folder.mkdir()
            for name, raw in files.items():(folder / name).write_bytes(raw)
            (folder / "clock.json").write_bytes(clock); (folder / "receipt.json").write_bytes(receipt)
            descriptors.append({"capture":str(folder/"capture.json"),"capture_sha256":c.sha(files["capture.json"]),
                "clock":str(folder/"clock.json"),"clock_sha256":c.sha(clock),"receipt":str(folder/"receipt.json"),"receipt_sha256":c.sha(receipt)})
        index = {"schema_version":2,"kind":prepare.INDEX_KIND,"profile":str(profile_path),"profile_sha256":c.sha(profile_raw),
            "run_start_epoch":T,"sources":descriptors}
        path = root / "index.json"; path.write_bytes(encoded(index)); return path

    def test_empty_background_asset_preserved_without_fabricated_events_or_empty_windows(self):
        registry = self.signed()
        for action in ("discovery_action", "fixture_read"):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                operations = {"authentication", "execution_context", "session_open", action}
                sources = {"DMZ":self.select_fixture("DMZ",registry,operations), "INTERNAL":self.select_fixture("INTERNAL",registry,set())}
                index = self.write_index(root,sources); output=root/"prepared"
                reservation = prepare.prepare(index,c.sha(index.read_bytes()),output)
                windows,_,native,manifest,_ = prepare.load_prepared(output,reservation["manifest_sha256"])
                self.assertEqual(len(native.facts),2)
                self.assertTrue(all(fact["asset_id"] == "DMZ" for fact in native.facts))
                self.assertTrue(all(window["events"] for window in windows))
                self.assertEqual(len(manifest["sources"]),2)
                self.assertTrue((output/"source-001-journal.jsonl").is_file())
                self.assertEqual((output/"source-001-journal.jsonl").read_bytes(),b"")

    def test_entire_empty_episode_refused_without_prepared_result(self):
        registry = self.signed()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); output = root / "prepared"
            index = self.write_index(root,{asset:self.select_fixture(asset,registry,set()) for asset in ("DMZ","INTERNAL")})
            with self.assertRaisesRegex(ValueError,"observed windows"):
                prepare.prepare(index,c.sha(index.read_bytes()),output)
            self.assertFalse(output.exists())

    def test_actual_peer_signed_context_and_remote_original_actor_not_privileged_service(self):
        registry=self.signed(approved=False)
        sources=[self.observed(asset,registry) for asset in ("DMZ","INTERNAL")]
        windows,assessments,bindings,proof=ctx.derive(sources,self.profile(),T,1.)
        target=next(f for f in sources[1].facts if f["operation"]=="remote_session_open")
        assessment=assessments[target["event_id"]]
        self.assertEqual(assessment.to_dict()["principal_id"],"qa_tr")
        self.assertFalse(assessment.source_context["scope_match"])
        self.assertEqual(proof[target["event_id"]]["actual_transport_assessment"]["principal_id"],"dmz_svc_tr")
        self.assertTrue(proof[target["event_id"]]["actual_transport_assessment"]["source_context"]["scope_match"])
        binding=next(b for b in bindings if b["selector"]["event_id"]==target["event_id"])
        self.assertEqual(binding["authority"],"trusted_proxy");self.assertEqual(binding["server_session_id"],old.SESSION)
        self.assertEqual(target["session_id"],"d"*64);self.assertEqual(len(proof[target["event_id"]]["complete_native_chain_event_ids"]),4)

    def test_future_source_receipt_never_backfills_original_actor(self):
        registry=self.signed()
        sources=[self.observed("DMZ",registry,received=T+2.3),self.observed("INTERNAL",registry)]
        _,assessments,bindings,proof=ctx.derive(sources,self.profile(),T,1.)
        for fact in sources[1].facts:
            self.assertFalse(assessments[fact["event_id"]].available)
            self.assertEqual(next(b for b in bindings if b["selector"]["event_id"]==fact["event_id"])["entity_kind"],"server_session")
            self.assertEqual(proof[fact["event_id"]]["association"],"original_actor_unknown_or_not_received_at_first_watermark")

    def test_producer_flags_and_signature_cannot_replace_independent_recompute(self):
        files,clock,receipt=self.fixture("DMZ",self.signed())
        changed=copy.deepcopy(files);row=json.loads(changed["journal.jsonl"].splitlines()[0]);envelope=json.loads(row["MESSAGE"])
        envelope["producer_assessment"]["source_context"]["scope_match"]=False;row["MESSAGE"]=json.dumps(envelope)
        lines=changed["journal.jsonl"].splitlines();lines[0]=encoded(row).rstrip(b"\n");changed["journal.jsonl"]=b"\n".join(lines)+b"\n"
        # Even an externally re-pinned enclosing capture cannot make a supplied
        # flag authoritative. Rebuild only file checksums/receipt, not evidence.
        m=json.loads(changed["capture.json"])
        for a in m["artifacts"]:
            a.update(sha256=c.sha(changed[a["path"]]),bytes=len(changed[a["path"]]))
        changed["capture.json"]=encoded(m);r=json.loads(receipt);r["raw_manifest_sha256"]=c.sha(changed["capture.json"])
        for name,item in r["files"].items():item.update(sha256=c.sha(changed[name]),bytes=len(changed[name]))
        with self.assertRaisesRegex(ValueError,"producer flags"):
            ctx.read_source(changed,clock,encoded(r),self.profile(),T)

    def test_missing_actor_chain_never_uses_service_administration_as_actor_approval(self):
        source=self.observed("INTERNAL",self.signed())
        _,assessments,_,proof=ctx.derive([source],self.profile(),T,1.)
        self.assertTrue(all(not item.available for item in assessments.values()))
        self.assertTrue(all(row["actual_transport_assessment"]["principal_id"]=="dmz_svc_tr" for row in proof.values()))
        self.assertTrue(all(row["original_actor_certificate_sha256"] is None for row in proof.values()))

    def test_signed_capsule_prepare_teacher_readmission_and_symmetric_approved_guard(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);registry=self.signed();profile=self.profile();profile_path=root/"profile-input.json";profile_path.write_bytes(encoded(profile))
            descriptors=[]
            for asset in ("DMZ","INTERNAL"):
                folder=root/asset.lower();folder.mkdir();files,clock,receipt=self.fixture(asset,registry)
                for name,raw in files.items():(folder/name).write_bytes(raw)
                (folder/"clock.json").write_bytes(clock);(folder/"receipt.json").write_bytes(receipt)
                descriptors.append({"capture":str(folder/"capture.json"),"capture_sha256":c.sha(files["capture.json"]),
                    "clock":str(folder/"clock.json"),"clock_sha256":c.sha(clock),"receipt":str(folder/"receipt.json"),"receipt_sha256":c.sha(receipt)})
            index={"schema_version":2,"kind":prepare.INDEX_KIND,"profile":str(profile_path),"profile_sha256":c.sha(encoded(profile)),"run_start_epoch":T,"sources":descriptors}
            path=root/"index.json";path.write_bytes(encoded(index))
            output=root/"prepared";result=prepare.prepare(path,c.sha(path.read_bytes()),output)
            windows,checked,native,manifest,admission=prepare.load_prepared(output,result["manifest_sha256"],expected_inventory=result["payload_artifacts"])
            self.assertEqual(len(native.facts),8);self.assertEqual(manifest["schema_version"],2)
            self.assertEqual(len(admission.assessments_by_event),8)
            self.assertTrue(admit_authorization_windows(windows,checked,admission)["applicable"])
            for candidate in (0,3,4,5):
                guarded=authz_context.assess_native_authorization(windows[0],candidate,checked,admission.assessments_by_event)
                self.assertFalse(guarded["applicable"])
                self.assertIn(authz_context.DUAL_USE_MODE,guarded["reasons"])
            self.assertTrue(all(fact["session_id"]=="d"*64 for fact in native.facts if fact["asset_id"]=="INTERNAL"))
            # Re-pinning an edited serialized context does not turn it into a
            # typed assessment: the loader replays all original source facts.
            enrichment=json.loads((output/"context-enrichment.json").read_bytes())
            next(iter(enrichment["assessments"].values()))["source_context"]["scope_match"]=False
            raw=encoded(enrichment);(output/"context-enrichment.json").write_bytes(raw)
            manifest["files_sha256"]["context-enrichment.json"]=c.sha(raw);rewritten=encoded(manifest);(output/"manifest.json").write_bytes(rewritten)
            with self.assertRaisesRegex(ValueError,"differ from independent replay"):
                prepare.load_prepared(output,c.sha(rewritten))

    def test_issuer_signature_and_receipt_inventory_are_required(self):
        files,clock,receipt=self.fixture("DMZ",self.signed())
        envelope=json.loads(files["signed-registry.json"]);signature=bytearray(base64.b64decode(envelope["signature_base64"]));signature[0]^=1;envelope["signature_base64"]=base64.b64encode(signature).decode()
        changed=copy.deepcopy(files);changed["signed-registry.json"]=encoded(envelope);manifest=json.loads(changed["capture.json"])
        manifest["protected_custody_before"]["signed_registry"].update(bytes=len(changed["signed-registry.json"]),sha256=c.sha(changed["signed-registry.json"]))
        manifest["protected_custody_after"]=copy.deepcopy(manifest["protected_custody_before"])
        for item in manifest["artifacts"]:item.update(bytes=len(changed[item["path"]]),sha256=c.sha(changed[item["path"]]))
        changed["capture.json"]=encoded(manifest)
        with self.assertRaisesRegex(ValueError,"signature verification failed"):
            ctx.read_source(changed,clock,receipt,self.profile(),T)
        missing=json.loads(receipt);missing["files"].pop("issuer.pub")
        with self.assertRaisesRegex(ValueError,"complete raw"):
            ctx.read_source(files,clock,encoded(missing),self.profile(),T)
