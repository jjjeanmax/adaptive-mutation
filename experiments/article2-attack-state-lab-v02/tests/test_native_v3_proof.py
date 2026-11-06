"""Constructed root/Journal/kernel fixtures, never real host audit evidence.

Temporary genuine PKI/signatures check public TLS-pin and policy composition.
OS custody/audit reports below are explicitly software boundary fixtures.
"""
import base64
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

LAB=Path(__file__).resolve().parents[1];SOURCE=LAB/"deployment/native-state-sensor-v3"
sys.path.insert(0,str(SOURCE))
import contract_v3 as c
import producer_v3 as producer
import capture_v3 as capture
import evidence_v3 as evidence

spec=importlib.util.spec_from_file_location("native_v3_temporary_PKI_fixture",LAB/"tests/test_native_service_v3.py")
tls=importlib.util.module_from_spec(spec);spec.loader.exec_module(tls)
T=1700000000.;UID=62020;PYTHON="/usr/bin/python3.12"


class NativeV3ProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tls.NativePersistentTLSV3Tests.setUpClass();cls.pki=tls.NativePersistentTLSV3Tests.pki
        cls.pins=tls.NativePersistentTLSV3Tests.pins;cls.fixture_sha=tls.NativePersistentTLSV3Tests.fixture_sha
        cls.fixture_bytes=len(tls.NativePersistentTLSV3Tests.fixture_path.read_bytes())
        cls.openssl=producer.authz_module()._openssl(None)
        subprocess.run([cls.openssl,"genpkey","-algorithm","ED25519","-out",str(cls.pki/"issuer.key")],check=True,capture_output=True)
        subprocess.run([cls.openssl,"pkey","-in",str(cls.pki/"issuer.key"),"-pubout","-out",str(cls.pki/"issuer.pub")],check=True,capture_output=True)
        cls.public=(cls.pki/"issuer.pub").read_bytes();cls.public_pin=c.sha(cls.public)
    @classmethod
    def tearDownClass(cls):tls.NativePersistentTLSV3Tests.tearDownClass()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
        self.boots={asset:str(uuid.uuid4()) for asset in c.ASSETS};self.producers={asset:str(uuid.uuid4()) for asset in c.ASSETS}
        self.registry_raw=self.signed();self.registry=producer.authz_module().verify_registry(self.registry_raw,self.public,expected_issuer="fixture-authority",expected_public_key_sha256=self.public_pin)
        self.transports={asset:self.transport(asset) for asset in c.ASSETS}
        self.contexts={asset:self.context(asset) for asset in c.ASSETS};self.native={asset:self.records(asset) for asset in c.ASSETS}
        self.journals={asset:self.journal(asset) for asset in c.ASSETS};self.audits={asset:self.audit(asset) for asset in c.ASSETS}
        self.profile=self.make_profile()
    def signed(self):
        subjects=[{"kind":"certificate_sha256","identifier":self.pins[role],"principal_id":role,"principal_type":"tester" if role=="qa" else "service","allowlisted":True} for role in("qa","svc")]
        tickets=[{"ticket_id":"fixture-"+role,"issuer_id":"fixture-authority","principal_id":role,"valid_from_epoch":T-1,"valid_until_epoch":T+10,"status":"approved",
            "scopes":[{"asset_id":asset,"operation":operation,"route":None,"method":None} for asset in c.ASSETS for operation in("open_session","inventory","remote_inventory","read_fixture")]} for role in("qa","svc")]
        payload={"schema_version":1,"registry_id":"fixture-policy","issuer_id":"fixture-authority","issued_epoch":T-2,"subjects":subjects,"tickets":tickets}
        authz=producer.authz_module();(self.pki/"message.bin").write_bytes(authz.canonical_payload(payload))
        subprocess.run([self.openssl,"pkeyutl","-sign","-rawin","-inkey",str(self.pki/"issuer.key"),"-in",str(self.pki/"message.bin"),"-out",str(self.pki/"signature.bin")],check=True,capture_output=True)
        return c.canonical({"payload":payload,"signature_base64":base64.b64encode((self.pki/"signature.bin").read_bytes()).decode()})
    def transport(self,asset):
        return {"schema_version":3,"asset_id":asset,"uid":UID,"python_executable":PYTHON,"fixture_sha256":self.fixture_sha,
            "allowed_peers":[{"ip":"10.10.20.10" if asset=="DMZ" else c.ASSETS["DMZ"],"certificate_sha256":self.pins["qa" if asset=="DMZ" else "svc"]}],
            "server_cert":"/etc/lab02-native/server.crt","server_key":"/etc/lab02-native/server.key","ca_cert":"/etc/lab02-native/ca.crt"}
    def context(self,asset):
        return {"schema_version":3,"kind":producer.CONTEXT_KIND,"asset_id":asset,"producer_id":self.producers[asset],"source_boot_id":self.boots[asset],
            "issuer_id":"fixture-authority","public_key_sha256":self.public_pin,"registry_path":str(producer.REGISTRY),"public_key_path":str(producer.PUBLIC_KEY),
            "source_sha256":producer.source_pins(),"unit_sha256":producer.unit_sha256(),"transport_sha256":c.sha(c.canonical(self.transports[asset])),
            "outgoing_credentials":[] if asset=="INTERNAL" else [{"peer_certificate_sha256":self.pins["qa"],"certificate_sha256":self.pins["svc"],
                "certificate_path":"/etc/lab02-native-context-v3/tls/svc.crt","private_key_path":"/etc/lab02-native-context-v3/tls/svc.key"}]}
    def records(self,asset):
        internal=asset=="INTERNAL";pid=223 if internal else 123;ticks=100040 if internal else 100000;sid="b"*64 if internal else "a"*64
        channel={"client":[c.ASSETS["DMZ"] if internal else "10.10.20.10",51000 if internal else 50000],"server":[c.ASSETS[asset],c.PORT]}
        def row(operation,delta,**extra):
            return {"schema_version":3,"producer":c.PRODUCER,"boot_id":self.boots[asset],"pid":pid,"start_ticks":ticks,"process_ref":f"{pid}:{ticks}","session_id":sid,
                "operation":operation,"result":"success","occurred_epoch":T+delta,"monotonic_ns":round((1000+delta)*1e9),"socket":copy.deepcopy(channel),**extra}
        start=.41 if internal else .01
        result=[row("authentication",start,peer_certificate_sha256=self.pins["svc" if internal else "qa"],tls_version="TLSv1.3"),row("execution_context",start+.01),
            row("session_open",start+.011,auth_session_id=sid,connection_id=c.connection_id(channel["client"],channel["server"]))]
        delta=.65 if internal else .25
        result.append(row("discovery_action",delta,started_epoch=T+delta-.006,completed_epoch=T+delta-.004,
            started_monotonic_ns=round((1000+delta-.006)*1e9),completed_monotonic_ns=round((1000+delta-.004)*1e9),discovery="uname",inventory={"system":"Linux","node":asset}))
        if not internal:
            remote={"client":[c.ASSETS["DMZ"],51000],"server":[c.ASSETS["INTERNAL"],c.PORT]}
            result.append(row("remote_connection",.4,remote_socket=remote,connection_id=c.connection_id(remote["client"],remote["server"]),auth_session_id="b"*64,target_asset_id="INTERNAL",connect_started_epoch=T+.395,connect_completed_epoch=T+.4))
        else:
            result.append(row("fixture_read",.85,started_epoch=T+.844,completed_epoch=T+.848,started_monotonic_ns=1000844000000,completed_monotonic_ns=1000848000000,
                fixture={"path":str(c.FIXTURE),"device":2049,"inode":99,"fd":9,"bytes_read":self.fixture_bytes,"sha256":self.fixture_sha}))
            result.append(row("response_queued",.86,application_bytes_queued=200,transport_delivery_proven=False))
        return result
    def journal(self,asset):
        envelopes=[];emitter=producer.ContextEmitter(self.contexts[asset],self.registry,sender=lambda value:envelopes.append(copy.deepcopy(value)))
        for native in self.native[asset]:
            if native["operation"]=="remote_connection":emitter.selected_outgoing[emitter.session_key(native)]=self.pins["svc"]
            emitter.emit(native)
        return [{"__CURSOR":f"{asset}-cursor-{index}","__REALTIME_TIMESTAMP":str(round((native["occurred_epoch"]+(.06 if native["operation"]=="remote_connection" else .001))*1e6)),
            "_BOOT_ID":self.boots[asset].replace("-",""),"_PID":str(native["pid"]),"_UID":str(UID),"_SYSTEMD_UNIT":c.UNIT,"SYSLOG_IDENTIFIER":c.IDENTIFIER,"MESSAGE":c.canonical(envelope).decode()}
            for index,(native,envelope) in enumerate(zip(self.native[asset],envelopes))]
    def syscall(self,number,serial,delta,*,pid,ppid,exit=0,extra="",records=()):
        base=f"msg=audit({T+delta:.3f}:{serial}): "
        rows=[f'type=SYSCALL {base}arch=c000003e syscall={number} success=yes exit={exit} pid={pid} ppid={ppid} uid={UID} exe="{PYTHON}" key="{capture.AUDIT_KEY}" {extra}']
        rows += [f"type={kind} {base}{body}" for kind,body in records];rows.append("type=EOE "+base)
        return ("\n".join(rows)+"\n").encode()
    def audit(self,asset):
        internal=asset=="INTERNAL";pid,parent=(223,200) if internal else(123,100);client=self.native[asset][0]["socket"]["client"]
        sock=(b"\x02\x00"+client[1].to_bytes(2,"big")+bytes(map(int,client[0].split(".")))+b"\x00"*8).hex()
        result=self.syscall(43,11 if internal else 1,.39 if internal else -.1,pid=parent,ppid=1,exit=7,records=[("SOCKADDR","saddr="+sock)])
        result+=self.syscall(59,12 if internal else 2,.4 if internal else 0.,pid=pid,ppid=parent,records=[("EXECVE",f'argc=5 a0="{PYTHON}" a1="{c.CODE}/native_service_v3.py" a2="worker" a3="--fd" a4="7"')])
        result+=self.syscall(63,13 if internal else 3,.646 if internal else .246,pid=pid,ppid=parent)
        if internal:
            result+=self.syscall(257,14,.845,pid=pid,ppid=parent,exit=9,records=[("PATH",f'name="{c.FIXTURE}" inode=99 dev=08:01')])
            result+=self.syscall(0,15,.846,pid=pid,ppid=parent,exit=self.fixture_bytes,extra="a0=9")
        else:
            sock=(b"\x02\x00"+c.PORT.to_bytes(2,"big")+bytes(map(int,c.ASSETS["INTERNAL"].split(".")))+b"\x00"*8).hex()
            result+=self.syscall(42,4,.397,pid=pid,ppid=parent,records=[("SOCKADDR","saddr="+sock)])
        return result
    def make_profile(self):
        sources={asset:{"asset_id":asset,"boot_id":self.boots[asset],"producer_id":self.producers[asset],"context_enrollment_raw_sha256":c.sha(c.canonical(self.contexts[asset])),
            "source_sha256":capture.source_pins(),"audit_device":8,"audit_inode":900 if asset=="DMZ" else 901,"audit_start_offset":500,"source_start_epoch":T-.15,
            "python_executable_sha256":"d"*64,"issuer_id":"fixture-authority","public_key_sha256":self.public_pin} for asset in c.ASSETS}
        return {"native_delegated_admission_v3":{"schema_version":3,"kind":evidence.ENROLLMENT_KIND,"kernel_proof_contract":capture.KERNEL_PROOF_CONTRACT,"run_id":"software-fixture","reference_clock_id":"fixture-clock","run_origin_epoch":T-.2,
            "observer_epoch_id":str(uuid.uuid4()),"provider_sha256":evidence._MODULE_SHA,"source_sha256":capture.source_pins(),"sources":sources,"max_events":100,"max_bytes":4*1024*1024}}
    def enrollment(self):return evidence.verify_enrollment(self.profile,expected_profile_sha256=c.sha(c.canonical(self.profile)))
    def snapshot(self,asset,*,journal=None,audit=None):
        source=self.profile["native_delegated_admission_v3"]["sources"][asset];context=self.contexts[asset];transport=self.transports[asset]
        files={"context-enrollment.json":c.canonical(context),"native-transport.json":c.canonical(transport),"signed-registry.json":self.registry_raw,"issuer.pub":self.public,
            "journal.jsonl":b"".join(c.canonical(row)+b"\n" for row in(self.journals[asset] if journal is None else journal)),"audit.log":self.audits[asset] if audit is None else audit}
        if asset=="DMZ":files["outgoing-cert-00.pem"]=(self.pki/"svc.crt").read_bytes()
        paths={name:(str(c.CODE/name),pin) for name,pin in capture.source_pins().items()}
        for unit in(c.UNIT,"lab02-native-capture-v3.service"):paths[unit]=("/etc/systemd/system/"+unit,capture.source_pins()[unit])
        paths.update({"authz_context.py":("/opt/lab02/authz_context.py",producer.AUTHZ_SHA),"context-enrollment.json":(str(producer.CONFIG),c.sha(files["context-enrollment.json"])),
            "native-transport.json":(str(c.CONFIG),c.sha(files["native-transport.json"])),"signed-registry.json":(str(producer.REGISTRY),c.sha(self.registry_raw)),"issuer.pub":(str(producer.PUBLIC_KEY),self.public_pin),
            "fixture":(str(c.FIXTURE),self.fixture_sha),"python_executable":(PYTHON,"d"*64)})
        if asset=="DMZ":paths["outgoing-cert-00.pem"]=(context["outgoing_credentials"][0]["certificate_path"],c.sha(files["outgoing-cert-00.pem"]))
        custody={name:{"path":path,"uid":0,"gid":0,"mode":0o444 if name=="fixture" else 0o644,"device":2049 if name=="fixture" else 8,"inode":99 if name=="fixture" else 100+i,"nlink":1,
            "bytes":len(files[name]) if name in files else self.fixture_bytes if name=="fixture" else 100,"sha256":pin} for i,(name,(path,pin))in enumerate(paths.items())}
        binding={"boot_id":self.boots[asset],"pid":100 if asset=="DMZ" else 200,"start_ticks":99999,"process_ref":("100" if asset=="DMZ" else "200")+":99999","uid":UID,
            "python_executable":PYTHON,"argv":["/usr/bin/python3","-B",str(c.CODE/"native_service_v3.py"),"serve"],"invocation_id":"f"*32}
        audit_custody={"path":"/var/log/audit/audit.log","uid":0,"gid":0,"mode":0o640,"device":source["audit_device"],"inode":source["audit_inode"],"nlink":1,"size":500+len(files["audit.log"]),"file_type":"regular"}
        return {"schema_version":3,"kind":capture.KIND,"kernel_proof_contract":capture.KERNEL_PROOF_CONTRACT,"asset_id":asset,"boot_id":self.boots[asset],"producer_id":self.producers[asset],"source_start_epoch":T-.15,
            "read_started_epoch":T+2,"read_completed_epoch":T+2,"read_started_monotonic_ns":1002000000000,"read_completed_monotonic_ns":1002000000000,"clock_ticks":100,
            "audit_device":source["audit_device"],"audit_inode":source["audit_inode"],"audit_start_offset":500,"audit_end_offset":500+len(files["audit.log"]),"audit_status_before":{"enabled":"1","lost":"0","backlog":"0","pid":"44"},
            "audit_status_after":{"enabled":"1","lost":"0","backlog":"0","pid":"44"},"audit_file_custody_before":copy.deepcopy(audit_custody),"audit_file_custody_after":copy.deepcopy(audit_custody),
            "listener_binding":binding,"custody":custody,"registry_reference":producer.registry_reference(self.registry),
            "outgoing_certificates":[] if asset=="INTERNAL" else [{"peer_certificate_sha256":self.pins["qa"],"certificate_sha256":self.pins["svc"],"artifact":"outgoing-cert-00.pem"}],
            "files_base64":{name:base64.b64encode(raw).decode() for name,raw in files.items()}}
    def receipt(self,raw,asset,when,kind):
        before=T+1.9 if kind==capture.RECEIPT_KIND else when
        return c.canonical({"schema_version":3,"kind":kind,"asset_id":asset,"boot_id":self.boots[asset],"reference_clock_id":"fixture-clock","sha256":c.sha(raw),"bytes":len(raw),"reference_before_epoch":before,"reference_received_epoch":when,"qpc_duration_ns":round((when-before)*1e9)})
    def clocks(self,when=T+3):
        result={}
        for asset in c.ASSETS:
            raw=c.canonical({"schema_version":1,"asset_id":asset,"boot_id":self.boots[asset],"method":"reference-bracketed-native-clock","samples":[{"reference_before_epoch":point,"native_epoch":point,"reference_after_epoch":point} for point in(T-.2,T+2.5)],"valid_raw_start_epoch":T-.15,"valid_raw_end_epoch":T+2.5})
            result[asset]=[(raw,self.receipt(raw,asset,when,"independent_native_v3_clock_acquisition"))]
        return result
    def series(self,snapshots=None):
        folder=self.root/str(uuid.uuid4());writer=capture.DurableNativeAcquisitionSeriesV3(folder,self.profile)
        snapshots=snapshots or [(asset,self.snapshot(asset),T+2.1+i*.1) for i,asset in enumerate(c.ASSETS)]
        for asset,value,when in snapshots:
            raw=c.canonical(value);writer.append(asset,raw,self.receipt(raw,asset,when,capture.RECEIPT_KIND))
        writer.finalize();return {path.name:path.read_bytes() for path in folder.iterdir()}
    def batch(self,files=None,clocks=None):
        files=self.series() if files is None else files;clocks=self.clocks() if clocks is None else clocks
        inventory={name:c.sha(raw) for name,raw in files.items()}
        for asset,pairs in clocks.items():
            for index,pair in enumerate(pairs):
                for name,raw in zip((f"clock-{asset}-{index:03}.json",f"clock-receipt-{asset}-{index:03}.json"),pair):inventory[name]=c.sha(raw)
        return evidence.verify_native_series_v3(files,clocks,self.enrollment(),expected_input_inventory_sha256=c.sha(c.canonical(inventory)))

    def test_actual_new_producer_and_complete_series_preserve_parent_child_session(self):
        value=self.batch().authorized_record();self.assertFalse(value["pending"])
        facts=[event["fact"] for event in value["events"] if event["fact"] is not None]
        self.assertIn("collection_action",{fact["operation"]for fact in facts})
        self.assertEqual(sum(fact["operation"]=="remote_connection" for fact in facts),1)
        collection=next(event for event in value["events"] if event["fact"] and event["fact"]["operation"]=="collection_action")
        self.assertEqual(collection["fact"]["asset_id"],"INTERNAL");self.assertEqual(collection["fact"]["session_id"],"b"*64)
        self.assertIsNone(collection["origin_attribution"]["origin_server_session_id"])
        self.assertEqual(collection["origin_attribution"]["status"],"origin_unresolved_actual_child_transport")
        lineage=next(event for event in value["events"]if event["record_type"]=="lineage_update")
        self.assertEqual(lineage["origin_attribution"]["origin_server_session_id"],"a"*64)
        self.assertTrue(lineage["proof"]["context_only"])
        self.assertFalse(collection["fact"]["remote_delivery_proven"])
        self.assertEqual(collection["fact"]["claim_kind"],"collection_only_no_remote_completion")

    def test_offline_sealed_type_deterministic_stream_and_immutable_records(self):
        enrollment=self.enrollment();batch=self.batch();first=evidence.NativeV3AsOfAdmission(enrollment);second=evidence.NativeV3AsOfAdmission(enrollment)
        left=first.ingest(batch,admitted_at_epoch=T+3.1);right=second.ingest(batch,admitted_at_epoch=T+3.1)
        self.assertEqual([item.authorized_record()for item in left],[item.authorized_record()for item in right]);self.assertTrue(left)
        self.assertEqual(first.ingest(batch,admitted_at_epoch=T+3.2),())
        saved=left[0].authorized_record();saved["event_id"]="forged";self.assertNotEqual(left[0].authorized_record()["event_id"],"forged")
        with self.assertRaises(ValueError):evidence.AdmittedNativeDelegatedEventV3(saved)
        with self.assertRaises(ValueError):evidence.NativeV3AsOfAdmission(enrollment,mode="live")
        with self.assertRaises(ValueError):evidence.NativeV3AsOfAdmission(enrollment).ingest(left[0],admitted_at_epoch=T+4)

    def test_missing_kernel_proof_stays_pending_without_state_or_fabricated_event(self):
        internal=self.snapshot("INTERNAL",audit=self.audits["INTERNAL"].replace(b'key="lab02_native_v3_uid"',b'key="lab02_native_uid"'))
        value=self.batch(self.series([("DMZ",self.snapshot("DMZ"),T+2.1),("INTERNAL",internal,T+2.2)])).authorized_record()
        self.assertTrue(value["pending"]);self.assertFalse(any(event["fact"] and event["fact"]["asset_id"]=="INTERNAL" for event in value["events"]))
        self.assertFalse(any(event["fact"] and event["fact"]["operation"]=="remote_connection" for event in value["events"]))

    def test_old_source_unit_or_inner_version_cannot_be_relabelled(self):
        for change in("unit","inner"):
            row=copy.deepcopy(self.journals["DMZ"])
            if change=="unit":row[0]["_SYSTEMD_UNIT"]="lab02-data-agent-v2.service"
            else:
                envelope=c.strict_json(row[0]["MESSAGE"]);envelope["native"]["schema_version"]=1;row[0]["MESSAGE"]=c.canonical(envelope).decode()
            with self.subTest(change=change),self.assertRaises(ValueError):self.batch(self.series([("DMZ",self.snapshot("DMZ",journal=row),T+2.1)]))

    def test_fake_child_SID_or_policy_claim_cannot_close_actual_chain(self):
        rows=copy.deepcopy(self.journals["DMZ"]);envelope=c.strict_json(rows[-1]["MESSAGE"]);envelope["native"]["auth_session_id"]="c"*64;rows[-1]["MESSAGE"]=c.canonical(envelope).decode()
        value=self.batch(self.series([("DMZ",self.snapshot("DMZ",journal=rows),T+2.1),("INTERNAL",self.snapshot("INTERNAL"),T+2.2)])).authorized_record()
        self.assertFalse(any(event["fact"] and event["fact"]["operation"]=="remote_connection"for event in value["events"]))
        collection=next(event for event in value["events"]if event["fact"] and event["fact"]["operation"]=="collection_action")
        self.assertEqual(collection["origin_attribution"]["status"],"origin_unresolved_actual_child_transport")
        rows=copy.deepcopy(self.journals["DMZ"]);envelope=c.strict_json(rows[0]["MESSAGE"]);envelope["producer_assessment"]["source_context"]["managed_device"]=True;rows[0]["MESSAGE"]=c.canonical(envelope).decode()
        with self.assertRaisesRegex(ValueError,"signed_context"):self.batch(self.series([("DMZ",self.snapshot("DMZ",journal=rows),T+2.1)]))

    def test_late_unused_EOE_does_not_delay_required_positive_disk_records(self):
        partial=self.audits["INTERNAL"].rsplit(b'type=EOE',1)[0]
        files=self.series([("INTERNAL",self.snapshot("INTERNAL",audit=partial),T+2.1),("DMZ",self.snapshot("DMZ"),T+2.2),("INTERNAL",self.snapshot("INTERNAL"),T+2.4)])
        value=self.batch(files).authorized_record();collection=next(event for event in value["events"]if event["fact"] and event["fact"]["operation"]=="collection_action")
        self.assertEqual(collection["raw_receipt_epoch"],T+2.1);self.assertEqual(collection["proof_complete_epoch"],T+3)
        reads=[item for item in collection["proof"]["prerequisites"]if "audit_id"in item and item["audit_id"].endswith(":15")]
        self.assertTrue(reads);self.assertTrue(all(item["raw_receipt_epoch"]==T+2.1 for item in reads))

    def test_deleted_poll_duplicate_cursor_context_or_clock_corruption_refused(self):
        files=self.series();files.pop("receipt-00001.json")
        with self.assertRaises(ValueError):self.batch(files)
        rows=self.journals["DMZ"]+[self.journals["DMZ"][-1]]
        with self.assertRaisesRegex(ValueError,"repeated"):self.batch(self.series([("DMZ",self.snapshot("DMZ",journal=rows),T+2.1)]))
        clocks=self.clocks();clock=c.strict_json(clocks["DMZ"][0][0]);clock["boot_id"]=str(uuid.uuid4());raw=c.canonical(clock)
        clocks["DMZ"]=[(raw,self.receipt(raw,"DMZ",T+3,"independent_native_v3_clock_acquisition"))]
        with self.assertRaisesRegex(ValueError,"clock"):self.batch(clocks=clocks)

    def test_callback_cannot_admit_before_proof_or_retime_prior_output(self):
        batch=self.batch();observer=evidence.NativeV3AsOfAdmission(self.enrollment())
        with self.assertRaisesRegex(ValueError,"not_available"):observer.ingest(batch,admitted_at_epoch=T+2.9)
        output=observer.ingest(batch,admitted_at_epoch=T+3.1);frozen=[item.authorized_record()for item in output]
        self.assertTrue(all(item["age_at_admission_s"]>0 for item in frozen));self.assertTrue(all(item["admission_mode"]=="offline_replay"for item in frozen))
        with self.assertRaisesRegex(ValueError,"clock_regression"):observer.ingest(batch,admitted_at_epoch=T+3)
        self.assertEqual(frozen,[item.authorized_record()for item in output])

    def test_complete_source_inventory_empty_never_manufactures_q0(self):
        files=self.series([("DMZ",self.snapshot("DMZ",journal=[],audit=b""),T+2.1)])
        batch=self.batch(files);self.assertEqual(batch.authorized_record()["events"],[])
        self.assertEqual(evidence.NativeV3AsOfAdmission(self.enrollment()).ingest(batch,admitted_at_epoch=T+3),())

    def test_native_payload_contains_no_credentials_fixture_body_or_ground_truth(self):
        raw=c.canonical(self.batch().authorized_record())
        self.assertNotIn(tls.NativePersistentTLSV3Tests.fixture_path.read_bytes(),raw)
        self.assertNotIn(b"BEGIN PRIVATE KEY",raw);self.assertNotIn(b"true_state",raw);self.assertNotIn(b"campaign",raw)

    def test_late_parent_is_context_only_with_stable_child_entity_and_own_proof_time(self):
        child=self.snapshot("INTERNAL");parent=self.snapshot("DMZ");clocks=self.clocks(when=T+2.6)
        early=self.batch(self.series([("INTERNAL",child,T+2.1)]),clocks)
        full=self.batch(self.series([("INTERNAL",child,T+2.1),("DMZ",parent,T+4)]),clocks)
        early_records=early.authorized_record()["events"];full_records=full.authorized_record()["events"]
        by_id={event["event_id"]:event for event in full_records}
        for event in early_records:
            self.assertEqual(event,by_id[event["event_id"]])
            self.assertEqual(event["proof_complete_epoch"],T+2.6)
        observer=evidence.NativeV3AsOfAdmission(self.enrollment());initial=observer.ingest(early,admitted_at_epoch=T+2.7)
        saved=[record.authorized_record()for record in initial]
        later=[record.authorized_record()for record in observer.ingest(full,admitted_at_epoch=T+4.1)]
        lineage=[record for record in later if record["record_type"]=="lineage_update"]
        self.assertEqual(len(lineage),1);update=lineage[0]
        self.assertIsNone(update["payload"]["native_fact"]);self.assertTrue(update["payload"]["context_only"])
        self.assertEqual(update["source_epoch"],saved[0]["source_epoch"])
        self.assertEqual(update["public_entity_id"],saved[0]["public_entity_id"])
        self.assertEqual(update["server_session_id"],"b"*64);self.assertEqual(update["proof_complete_epoch"],T+4)
        self.assertEqual(update["origin_attribution"]["origin_server_session_id"],"a"*64)
        self.assertFalse(any(record["source_epoch"]["asset_id"]=="INTERNAL" and record["record_type"]=="activity" for record in later))
        self.assertEqual(saved,[record.authorized_record()for record in initial])

    def test_audit_file_custody_and_fixture_root_object_must_match(self):
        for field,value in(("uid",1000),("mode",0o666),("nlink",2),("inode",42),("file_type","fifo")):
            snapshot=self.snapshot("INTERNAL");snapshot["audit_file_custody_before"][field]=value
            with self.subTest(field=field),self.assertRaisesRegex(ValueError,"audit_file_custody"):
                self.batch(self.series([("INTERNAL",snapshot,T+2.1)]))
        snapshot=self.snapshot("INTERNAL");snapshot["custody"]["fixture"]["inode"]+=1
        with self.assertRaisesRegex(ValueError,"fixture_object"):
            self.batch(self.series([("INTERNAL",snapshot,T+2.1)]))

    def test_raw_source_baseline_uses_independent_offset_before_reference_comparison(self):
        offset=100.
        for asset in c.ASSETS:
            for native in self.native[asset]:
                for name in("occurred_epoch","started_epoch","completed_epoch","connect_started_epoch","connect_completed_epoch"):
                    if name in native:native[name]-=offset
            self.journals[asset]=self.journal(asset)
            self.audits[asset]=re.sub(rb"audit\((\d+\.\d+):",lambda match:b"audit("+f"{float(match[1])-offset:.3f}".encode()+b":",self.audits[asset])
        self.profile=self.make_profile()
        for source in self.profile["native_delegated_admission_v3"]["sources"].values():source["source_start_epoch"]-=offset
        snapshots=[]
        for index,asset in enumerate(c.ASSETS):
            snapshot=self.snapshot(asset)
            for name in("source_start_epoch","read_started_epoch","read_completed_epoch"):snapshot[name]-=offset
            snapshots.append((asset,snapshot,T+2.1+index*.1))
        clocks=self.clocks()
        for asset,pairs in clocks.items():
            value=c.strict_json(pairs[0][0]);value["valid_raw_start_epoch"]-=offset;value["valid_raw_end_epoch"]-=offset
            for sample in value["samples"]:sample["native_epoch"]-=offset
            raw=c.canonical(value);clocks[asset]=[(raw,self.receipt(raw,asset,T+3,"independent_native_v3_clock_acquisition"))]
        value=self.batch(self.series(snapshots),clocks).authorized_record()
        collection=next(event for event in value["events"]if event["fact"] and event["fact"]["operation"]=="collection_action")
        self.assertAlmostEqual(collection["occurred_epoch"],T+.85,places=5)

    def test_root_collector_receipt_precedes_stderr_and_outcome_completion(self):
        key=b"offline-host-key";pin="SHA256:"+base64.b64encode(__import__("hashlib").sha256(key).digest()).decode().rstrip("=")
        class Clock:
            value=0.
            def time(self):return self.value
            def perf_counter_ns(self):return round(self.value*1e9)
        clock=Clock()
        class Channel:
            def shutdown_write(self):pass
            def recv_exit_status(self):clock.value=40.;return 0
            def makefile(self,mode):
                self_test.assertEqual(mode,"rb")
                stream=Output(b'{"software_fixture":true}\n');stream.channel=self
                return stream
        class Input(io.StringIO):channel=Channel()
        class Output(io.BytesIO):
            channel=Channel()
            def readline(self,maximum):clock.value=10.;return super().readline(maximum)
        class Errors(io.BytesIO):
            def read(self,maximum):clock.value=30.;return super().read(maximum)
        class Transport:
            def is_authenticated(self):return True
            def is_active(self):return True
            def get_remote_server_key(self):return type("Key",(),{"asbytes":lambda self:key})()
        class Connection:
            def get_transport(self):return Transport()
            def exec_command(self,*args,**kwargs):return Input(),Output(b'{"software_fixture":true}\n'),Errors(b"")
        self_test=self
        folder=self.root/"root-acquisition";folder.mkdir()
        with patch.object(capture,"time",clock):
            raw,receipt=capture.collect_root_poll(evidence.reader_query(self.enrollment(),"DMZ"),Connection(),expected_host_key_fingerprint=pin,reference_clock_id="fixture-clock",output_directory=folder)
        self.assertEqual(c.strict_json(receipt)["reference_received_epoch"],10.)
        self.assertEqual(c.strict_json((folder/"outcome.json").read_bytes())["outcome_received_epoch"],40.)
        self.assertEqual((folder/"capture.json").read_bytes(),raw)

    def test_late_revelation_of_earlier_clock_acquisition_halts_without_retiming(self):
        files=self.series();observer=evidence.NativeV3AsOfAdmission(self.enrollment())
        output=observer.ingest(self.batch(files,self.clocks(when=T+3)),admitted_at_epoch=T+3.1)
        saved=[record.authorized_record()for record in output]
        with self.assertRaisesRegex(ValueError,"prior_proof_acquisition_omitted"):
            observer.ingest(self.batch(files,self.clocks(when=T+2.8)),admitted_at_epoch=T+3.2)
        self.assertEqual(saved,[record.authorized_record()for record in output])


class NativeV3CollectorTransportTests(unittest.TestCase):
    """Paramiko-compatible text defaults; no SSH, host custody or audit claim."""
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.query={"asset_id":"DMZ","boot_id":"explicit-software-fixture"}
        self.key=b"explicit-software-host-key"
        self.pin="SHA256:"+base64.b64encode(hashlib.sha256(self.key).digest()).decode().rstrip("=")

    def fixture(self,raw,*,failure=None,status=0):
        owner=self;events=[];folder=self.root/(failure or "success");folder.mkdir()
        synced=set();directory_sync=[]
        class Clock:
            value=0.
            def time(self):return self.value
            def perf_counter_ns(self):return round(self.value*1e9)
        clock=Clock()
        def durable_before_wait(phase):
            events.append(phase)
            owner.assertEqual((folder/"capture.json").read_bytes(),raw)
            receipt=c.strict_json((folder/"receipt.json").read_bytes())
            owner.assertEqual(receipt["sha256"],c.sha(raw));owner.assertEqual(receipt["bytes"],len(raw))
            owner.assertEqual(receipt["reference_received_epoch"],10.)
            for name in("capture.json","receipt.json"):
                info=(folder/name).stat();owner.assertIn((info.st_dev,info.st_ino),synced)
            owner.assertEqual(directory_sync,[folder])
            if os.name=="posix":
                info=folder.stat();owner.assertIn((info.st_dev,info.st_ino),synced)
            if phase==failure:raise TimeoutError("explicit_later_wait_failure")
        class Channel:
            def __init__(self):self.wire=io.BytesIO(raw)
            def shutdown_write(self):events.append("query_shutdown")
            def makefile(self,mode):
                events.append("makefile_"+mode);owner.assertEqual(mode,"rb")
                return BinaryOutput(self)
            def recv_exit_status(self):
                durable_before_wait("exit_status");clock.value=40.;return status
        class Input(io.StringIO):
            def __init__(self,channel):super().__init__();self.channel=channel
            def write(self,value):events.append("query_write");return super().write(value)
        class DefaultTextOutput:
            def __init__(self,channel):self.channel=channel
            def readline(self,maximum):
                events.append("WRONG_default_text_readline")
                return self.channel.wire.readline(maximum).decode("utf-8")
            def read(self,maximum):
                events.append("WRONG_default_text_read")
                return self.channel.wire.read(maximum)
        class BinaryOutput:
            def __init__(self,channel):self.channel=channel
            def readline(self,maximum):
                events.append("binary_readline");clock.value=10.
                return self.channel.wire.readline(maximum)
            def read(self,maximum):
                durable_before_wait("stdout_remainder");clock.value=20.
                return self.channel.wire.read(maximum)
        class Errors:
            def read(self,maximum):
                durable_before_wait("stderr_read");clock.value=30.;return b""
        class Transport:
            def is_authenticated(self):return True
            def is_active(self):return True
            def get_remote_server_key(self):return type("Key",(),{"asbytes":lambda _self:owner.key})()
        class Connection:
            def __init__(self):self.channel=Channel()
            def get_transport(self):return Transport()
            def exec_command(self,*args,**kwargs):
                return Input(self.channel),DefaultTextOutput(self.channel),Errors()
        real_fsync=capture.os.fsync;real_sync=capture._sync
        def fsync(descriptor):
            info=os.fstat(descriptor)
            if failure=="receipt_fsync"and(folder/"receipt.json").exists():
                receipt_info=(folder/"receipt.json").stat()
                if(info.st_dev,info.st_ino)==(receipt_info.st_dev,receipt_info.st_ino):
                    raise OSError("explicit_receipt_fsync_failure")
            real_fsync(descriptor);synced.add((info.st_dev,info.st_ino))
        def sync(path):
            real_sync(path);directory_sync.append(path)
        return {"connection":Connection(),"folder":folder,"clock":clock,"events":events,"fsync":fsync,"sync":sync,
                "default_type":DefaultTextOutput,"binary_type":BinaryOutput}

    def collect(self,fixture):
        with patch.object(capture,"time",fixture["clock"]),patch.object(capture.os,"fsync",fixture["fsync"]),patch.object(capture,"_sync",fixture["sync"]):
            return capture.collect_root_poll(self.query,fixture["connection"],expected_host_key_fingerprint=self.pin,
                reference_clock_id="explicit-software-clock",output_directory=fixture["folder"])

    def test_default_text_transport_reopened_before_any_read_and_query(self):
        raw=b'{"software_fixture":true}\r\n';fixture=self.fixture(raw)
        returned,receipt_raw=self.collect(fixture)
        self.assertEqual(returned,raw)
        self.assertEqual(fixture["events"][:3],["makefile_rb","query_write","query_shutdown"])
        self.assertNotIn("WRONG_default_text_readline",fixture["events"])
        self.assertNotIn("WRONG_default_text_read",fixture["events"])
        self.assertEqual(c.strict_json(receipt_raw)["reference_received_epoch"],10.)
        outcome=c.strict_json((fixture["folder"]/"outcome.json").read_bytes())
        self.assertEqual(outcome["outcome_received_epoch"],40.)

    def test_non_UTF8_source_bytes_preserved_before_later_source_parse_refuses(self):
        raw=b'{"software_fixture":"\xff\x00"}\n';fixture=self.fixture(raw)
        returned,_=self.collect(fixture)
        self.assertEqual(returned,raw);self.assertEqual((fixture["folder"]/"capture.json").read_bytes(),raw)
        self.assertNotIn("WRONG_default_text_readline",fixture["events"])
        with self.assertRaises((UnicodeDecodeError,ValueError)):c.strict_json(returned)

    def test_later_wait_exceptions_retain_durable_original_bytes_and_first_receipt(self):
        raw=b'{"software_fixture":true}\n'
        for failure in("stdout_remainder","stderr_read","exit_status"):
            with self.subTest(failure=failure):
                fixture=self.fixture(raw,failure=failure)
                with self.assertRaisesRegex(TimeoutError,"explicit_later_wait_failure"):self.collect(fixture)
                self.assertEqual((fixture["folder"]/"capture.json").read_bytes(),raw)
                receipt=c.strict_json((fixture["folder"]/"receipt.json").read_bytes())
                self.assertEqual(receipt["reference_received_epoch"],10.)
                self.assertFalse((fixture["folder"]/"outcome.json").exists())

    def test_nonzero_remote_outcome_does_not_return_success_or_retime_capture(self):
        raw=b'{"software_fixture":true}\n';fixture=self.fixture(raw,status=17)
        with self.assertRaisesRegex(ValueError,"original capture/receipt retained"):self.collect(fixture)
        self.assertEqual(c.strict_json((fixture["folder"]/"outcome.json").read_bytes())["status"],17)
        self.assertEqual(c.strict_json((fixture["folder"]/"receipt.json").read_bytes())["reference_received_epoch"],10.)

    def test_receipt_fsync_failure_prevents_all_later_outcome_waits(self):
        fixture=self.fixture(b'{"software_fixture":true}\n',failure="receipt_fsync")
        with self.assertRaisesRegex(OSError,"explicit_receipt_fsync_failure"):self.collect(fixture)
        for phase in("stdout_remainder","stderr_read","exit_status"):self.assertNotIn(phase,fixture["events"])
        self.assertFalse((fixture["folder"]/"outcome.json").exists())

    def test_no_binary_channel_factory_refuses_before_query_or_any_read(self):
        fixture=self.fixture(b'{"software_fixture":true}\n');fixture["connection"].channel.makefile=None
        with self.assertRaisesRegex(ValueError,"binary SSH channel reader"):self.collect(fixture)
        self.assertEqual(fixture["events"],[]);self.assertEqual(list(fixture["folder"].iterdir()),[])

    def test_factory_that_still_returns_text_refuses_without_reencoding(self):
        fixture=self.fixture(b'{"software_fixture":true}\n')
        fixture["connection"].channel.makefile=lambda mode:fixture["default_type"](fixture["connection"].channel)
        with self.assertRaisesRegex(ValueError,"preserve original bytes"):self.collect(fixture)
        self.assertEqual(list(fixture["folder"].iterdir()),[])
        self.assertNotIn("stdout_remainder",fixture["events"])


if __name__=="__main__":unittest.main()
