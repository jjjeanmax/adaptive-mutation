"""Offline correlation failures and actual pinned-V2 session transitions.

Temporary credentials/keys below are synthetic fixtures, never measured data.
"""
import copy
from http.cookies import SimpleCookie
import importlib.util
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

LAB = Path(__file__).resolve().parents[1]
V3 = LAB / "deployment/corporate-services-v3"
sys.path.insert(0, str(V3))
import request_response_correlation_v3 as source
import normal_load_client_v2 as client

# Composition reuses signed synthetic registry/store fixtures only. Importing
# their module does not add its TestCase as another suite in this module.
_spec = importlib.util.spec_from_file_location("correlation_v3_legacy_test_fixture",
    LAB / "deployment/corporate-services-v2/tests/test_api_v2.py")
fixtures = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(fixtures)


class HeaderBag:
    def __init__(self, pairs):self.pairs = list(pairs)
    def keys(self):return list(dict.fromkeys(key for key, _ in self.pairs))
    def getlist(self, name):return [value for key, value in self.pairs if key.lower() == name.lower()]


class ClientResponse:
    def __init__(self, result, *, fail_body=False):
        self.status_code = int(result["status"].split()[0]); self.raw = SimpleNamespace(headers=HeaderBag(result["headers"]))
        self.body, self.fail_body, self.closed = result["body"], fail_body, False
    def iter_content(self, size):
        if self.fail_body:
            yield self.body[:1]
            raise OSError("synthetic-cookie-secret password-body-must-not-be-saved")
        yield self.body
    def close(self):self.closed = True


class JournalFixture:
    def __init__(self, enrollment):self.enrollment = enrollment; self.rows = []
    def record(self, row):self.rows.append(copy.deepcopy(row))


class CorrelationV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.V2Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.V2Tests.tearDownClass()

    def setUp(self):
        self.fixture = fixtures.V2Tests("runTest"); self.fixture.setUp()
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.metadata = source.enrollment(self.fixture.meta)
        self.journal = source.DurableJournal(self.root / "server", self.metadata); self.addCleanup(self.journal.close)
        self.fixture.app = source.make_app(self.fixture.store, self.journal, self.fixture.registry, self.metadata,
            authenticate=lambda name, password: name == "qa_a" and password == "fixture-correct", clock=lambda: 101.)
        self.enrollment = {"schema_version": 1, "kind": "root_pinned_normal_client_correlation_v2",
            "source_sha256": client.source_pins(), "server_producer_id": self.fixture.meta["producer_id"],
            "producer_enrollment_canonical_sha256": source.sha(source.canonical(self.metadata)), "own_principal": "qa_a",
            "credentials_file": "/home/lab02/.config/lab02-corporate-cohort-v3/fixture/own.json",
            "target": client.TARGET, "ca_sha256": "a"*64}

    def records(self):
        return [json.loads(line) for line in (self.journal.directory/"requests-v3.jsonl").read_bytes().splitlines()]

    def proof(self, result):return source.parse_headers(result["headers"], self.fixture.meta["producer_id"])

    def project_claim(self, row):
        return source.claim_for_record(row,
            producer_enrollment_canonical_sha256=self.enrollment["producer_enrollment_canonical_sha256"])

    def test_enrollment_digest_domains_are_explicit_and_independently_related(self):
        result=self.fixture.request();claim=self.proof(result)
        metadata=(self.journal.directory/"producer-v3.json").read_bytes()
        raw=(self.journal.directory/"requests-v3.jsonl").read_bytes()
        canonical_hash=source.sha(source.canonical(self.metadata));raw_hash=source.sha(metadata)
        self.assertNotEqual(raw_hash,canonical_hash)
        self.assertEqual(claim["producer_enrollment_canonical_sha256"],canonical_hash)
        projected=source.verify_api_journal_v3(metadata,raw,self.fixture.registry,
            producer_enrollment_raw_sha256=raw_hash)
        self.assertEqual(projected[0].claim()["producer_enrollment_canonical_sha256"],canonical_hash)
        with self.assertRaisesRegex(ValueError,"independently pinned"):
            source.verify_api_journal_v3(metadata,raw,self.fixture.registry,
                producer_enrollment_raw_sha256=canonical_hash)
        with self.assertRaisesRegex(ValueError,"unexpected_correlation_enrollment"):
            source.parse_headers(result["headers"],self.fixture.meta["producer_id"],
                producer_enrollment_canonical_sha256=raw_hash)
        bad=copy.deepcopy(self.enrollment)
        bad["server_enrollment_sha256"]=bad.pop("producer_enrollment_canonical_sha256")
        with self.assertRaises(ValueError):client.validate_enrollment(bad)

    def test_real_V2_records_actual_anonymous_and_rotated_SID_not_claimed_headers(self):
        malicious = str(uuid.uuid4())
        first = self.fixture.request(HTTP_X_LAB02_REQUEST_ID=malicious, HTTP_X_LAB02_SERVER_SESSION_ID=malicious,
            HTTP_X_LAB02_PROOF_VERSION="3")
        before = self.proof(first)
        self.assertNotEqual(before["request_id"], malicious); self.assertNotEqual(before["server_session_id"], malicious)
        self.assertIsNone(before["authentication_ref"])
        login = self.fixture.login(cookie=first["cookie"]); after = self.proof(login)
        self.assertNotEqual(before["server_session_id"], after["server_session_id"])
        self.assertEqual(after["authentication_ref"], "api-v2:"+after["producer_id"]+":"+after["request_id"])
        self.assertEqual([before, after], [self.project_claim(row["api_record_v2"]) for row in self.records()])
        self.assertNotIn(first["cookie"].encode(), (self.journal.directory/"requests-v3.jsonl").read_bytes())
        self.assertNotIn(login["cookie"].encode(), source.canonical(after))

    def test_failed_anonymous_login_has_real_SID_and_failed_attempt_record_not_success(self):
        result = self.fixture.request("/api/login", method="POST", body={"username":"qa_a", "password":"fixture-wrong"})
        proof = self.proof(result); row = self.records()[0]["api_record_v2"]
        self.assertTrue(result["status"].startswith("401")); self.assertIsNone(proof["authentication_ref"])
        self.assertEqual(proof["server_session_id"], row["session_after"]["session_id"])
        self.assertEqual(row["authentication"]["result"], "failure")
        self.assertEqual(row["authentication"]["evidence_ref"], "api-v2:"+proof["producer_id"]+":"+proof["request_id"])

    def test_response_proof_visible_only_after_successful_fsync(self):
        events = []; real = source.os.fsync
        def sync(fd):events.append("fsync"); return real(fd)
        with patch.object(source.os, "fsync", side_effect=sync):
            result = self.fixture.request()
        self.assertTrue(events); self.assertEqual(self.proof(result)["journal_sequence"], 1)
        with patch.object(source.os, "fsync", side_effect=OSError("synthetic-password-secret")):
            failed = self.fixture.request()
        self.assertTrue(failed["status"].startswith("503"))
        self.assertFalse(any(key.lower().startswith("x-lab02-") for key, _ in failed["headers"]))
        self.assertNotIn(b"synthetic-password-secret", failed["body"])
        self.assertTrue(self.journal._fault)

    def test_wrong_or_missing_typed_commit_and_partial_body_have_no_proof(self):
        self.fixture.request(); row = self.records()[0]["api_record_v2"]
        def upstream(environ, start):
            start("200 OK", [("X-Lab02-Request-ID", "synthetic-cookie-secret")])
            yield b"x"
            raise OSError("synthetic-password-secret")
        for state in ({}, {"row":row,"commit":None}):
            result={}
            body=b"".join(source._buffered_response(upstream,{"REQUEST_METHOD":"GET","PATH_INFO":"/api/session"},
                lambda status, headers:result.update(status=status,headers=headers),state,self.journal))
            self.assertTrue(result["status"].startswith("503")); self.assertNotIn(b"synthetic-password-secret", body)
            self.assertFalse(any(key.lower().startswith("x-lab02-") for key,_ in result["headers"]))

    def test_cookie_equal_to_public_SID_is_refused_before_headers(self):
        row = {"producer_id":self.fixture.meta["producer_id"],"case_id":self.fixture.meta["case_id"],"sequence":1,
            "access":{"request_id":str(uuid.uuid4()),"sensor_id":"internal-api-v2:"+self.fixture.meta["producer_id"],"status":200},
            "session_after":{"session_id":str(uuid.uuid4()),"principal":None,"authentication_ref":None}}
        receipt=self.journal.append("requests.jsonl", row)
        with self.assertRaisesRegex(ValueError,"bearer cookie"):
            source._response_headers(receipt,row,self.journal,"200 OK",[("Set-Cookie","lab02_session="+row["session_after"]["session_id"])])

    def test_health_and_unsupported_method_remain_without_fabricated_session(self):
        health=self.fixture.request("/healthz")
        self.assertTrue(health["status"].startswith("200"))
        with self.assertRaisesRegex(ValueError,"missing_correlation"):self.proof(health)
        bad=self.fixture.request(method="TRACE")
        self.assertTrue(bad["status"].startswith("400")); self.assertEqual(len(self.records()),1)
        with self.assertRaises(ValueError):self.proof(bad)

    def test_hash_chain_exclusive_files_and_replacement_guard(self):
        self.fixture.request();self.fixture.request()
        rows=self.records(); metadata_raw=(self.journal.directory/"producer-v3.json").read_bytes()
        self.assertEqual(rows[0]["previous_sha256"],source.sha(metadata_raw))
        self.assertEqual(rows[1]["previous_sha256"],source.sha(source.canonical(rows[0])))
        with self.assertRaises(FileExistsError):source.DurableJournal(self.journal.directory,self.metadata)
        (self.journal.directory/"requests-v3.jsonl").write_bytes(b"")
        result=self.fixture.request();self.assertTrue(result["status"].startswith("503"));self.assertTrue(self.journal._fault)

    def test_new_API_projection_replays_original_sessions_and_preserves_exact_envelopes(self):
        first=self.fixture.request();self.fixture.login(cookie=first["cookie"])
        metadata=(self.journal.directory/"producer-v3.json").read_bytes()
        raw=(self.journal.directory/"requests-v3.jsonl").read_bytes()
        projected=source.verify_api_journal_v3(metadata,raw,self.fixture.registry,
            producer_enrollment_raw_sha256=source.sha(metadata))
        self.assertIsInstance(projected,tuple);self.assertEqual(len(projected),2)
        for value,line,record in zip(projected,raw.splitlines(),self.records()):
            self.assertEqual(value.envelope_bytes,line)
            self.assertEqual(value.record_bytes,source.canonical(record["api_record_v2"]))
            self.assertEqual(value.claim(),self.project_claim(record["api_record_v2"]))
            self.assertEqual(value.record()["access"]["time"],101.)
            self.assertFalse(hasattr(value,"authorized_record"))  # No root custody inferred here.

    def test_projection_rejects_tail_chain_reorder_pin_and_even_rehashed_fake_authority(self):
        first=self.fixture.request();self.fixture.login(cookie=first["cookie"])
        metadata=(self.journal.directory/"producer-v3.json").read_bytes()
        raw=(self.journal.directory/"requests-v3.jsonl").read_bytes()
        for bad in (raw+b'{',b'\n'.join(reversed(raw.splitlines()))+b'\n'):
            with self.subTest(bytes=len(bad)),self.assertRaises(ValueError):
                source.verify_api_journal_v3(metadata,bad,self.fixture.registry,producer_enrollment_raw_sha256=source.sha(metadata))
        with self.assertRaises(ValueError):
            source.verify_api_journal_v3(metadata,raw,self.fixture.registry,producer_enrollment_raw_sha256="a"*64)
        float_version=json.loads(raw.splitlines()[0]);float_version["schema_version"]=3.0
        with self.assertRaisesRegex(ValueError,"chain, kind"):
            source.verify_api_journal_v3(metadata,source.canonical(float_version)+b'\n',self.fixture.registry,
                producer_enrollment_raw_sha256=source.sha(metadata))
        altered=self.records();altered[-1]["api_record_v2"]["authorization"]["http"]["source_context"]["managed_device"]=True
        previous=source.sha(metadata);changed=[]
        for value in altered:
            value["previous_sha256"]=previous;value["record_sha256"]=source.sha(source.canonical(value["api_record_v2"]))
            line=source.canonical(value);changed.append(line+b'\n');previous=source.sha(line)
        with self.assertRaisesRegex(ValueError,"authorization"):
            source.verify_api_journal_v3(metadata,b''.join(changed),self.fixture.registry,producer_enrollment_raw_sha256=source.sha(metadata))

    def test_partial_protected_write_never_exposes_response_claim_or_silently_drops_tail(self):
        real=source.os.write;calls=[]
        def short(fd,body):
            if not calls:
                calls.append(True);return real(fd,body[:8])
            return 0
        with patch.object(source.os,"write",side_effect=short):result=self.fixture.request()
        self.assertTrue(result["status"].startswith("503"));self.assertTrue(self.journal._fault)
        self.assertFalse(any(k.lower().startswith("x-lab02-") for k,_ in result["headers"]))
        metadata=(self.journal.directory/"producer-v3.json").read_bytes();raw=(self.journal.directory/"requests-v3.jsonl").read_bytes()
        self.assertTrue(raw);self.assertFalse(raw.endswith(b'\n'))
        with self.assertRaisesRegex(ValueError,"incomplete"):
            source.verify_api_journal_v3(metadata,raw,self.fixture.registry,producer_enrollment_raw_sha256=source.sha(metadata))

    def test_parser_rejects_duplicate_missing_wrongproducer_cookie_and_extra_claims(self):
        result=self.fixture.request();pairs=result["headers"]
        wanted=[p for p in pairs if p[0].lower().startswith("x-lab02-")]
        cases=[wanted+wanted[:1],wanted[:-1],wanted+[("X-Lab02-Forged-Authority","yes")],
            [(k,"synthetic-bearer-cookie" if k.lower()=="x-lab02-server-session-id" else v) for k,v in wanted]]
        for case in cases:
            with self.subTest(case=len(case)),self.assertRaises(ValueError):source.parse_headers(case)
        with self.assertRaisesRegex(ValueError,"unexpected_correlation_producer"):
            source.parse_headers(wanted,str(uuid.uuid4()))

    def client_session(self, *, body_failure=False, duplicate=False, callback=True):
        outer=self
        class Session:
            def __init__(self):self.cookie=None;self.calls=[];self.responses=[]
            def request(self, method, url, **options):
                route=url.removeprefix(client.TARGET);body=options.get("json")
                result=outer.fixture.request(route,method=method,body=body,cookie=self.cookie)
                self.cookie=result.get("cookie",self.cookie);self.calls.append((method,route,body,options))
                response=ClientResponse(result,fail_body=body_failure)
                if duplicate:response.raw.headers.pairs.append(next(p for p in result["headers"] if p[0].lower()=="x-lab02-request-id"))
                self.responses.append(response)
                if callback:
                    for hook in options["hooks"]["response"]:hook(response)
                return response
        return Session()

    def test_end_to_end_client_proof_matches_genuine_source_and_does_not_save_secrets(self):
        identity={"boot_id":str(uuid.uuid4()),"pid":123,"start_ticks":12,"executable":"offline-fixture",
            "executable_sha256":"b"*64,"argv_sha256":"c"*64}
        journal=client.Journal(self.root/"client.jsonl",self.enrollment,offline_identity=identity)
        self.addCleanup(journal.close);session=self.client_session()
        self.assertEqual(client._request(session,"GET","/api/session",journal,block=1,browser=0,phase="warmup"),(True,200))
        self.assertEqual(client._request(session,"POST","/api/login",journal,block=1,browser=0,phase="warmup",
            body={"username":"emp_tr","password":"fixture-correct"}),(True,200))
        summary=journal.close();saved=(self.root/"client.jsonl").read_bytes();rows=[json.loads(line) for line in saved.splitlines()]
        self.assertEqual(summary["rows"],2);self.assertEqual(summary["sha256"],source.sha(saved))
        self.assertEqual(session.calls[1][2]["username"],"qa_a")
        for record,server in zip(rows,self.records()):
            request=record["request"];self.assertEqual(request["response_claim"],self.project_claim(server["api_record_v2"]))
            self.assertLessEqual(request["invoke_monotonic_ns"],request["response_headers_callback_monotonic_ns"])
            self.assertLessEqual(request["response_headers_callback_monotonic_ns"],request["response_headers_return_monotonic_ns"])
            self.assertLessEqual(request["response_headers_return_monotonic_ns"],request["body_complete_monotonic_ns"])
            self.assertEqual(request["request_completion"],"body_complete")
            self.assertNotIn("send_epoch",request);self.assertNotIn("wire_send",request)
        self.assertNotIn(b"fixture-correct",saved)
        self.assertNotIn(session.cookie.encode(),saved)
        self.assertTrue(all(response.closed for response in session.responses))

    def test_body_failure_retains_actual_header_time_but_never_complete_or_secret(self):
        journal=JournalFixture(self.enrollment);session=self.client_session(body_failure=True)
        self.assertEqual(client._request(session,"GET","/api/session",journal,block=1,browser=0,phase="measurement"),(False,200))
        row=journal.rows[0];self.assertEqual(row["response_claim_parse"],"parsed")
        self.assertIsNotNone(row["response_headers_callback_monotonic_ns"]);self.assertIsNone(row["body_complete_monotonic_ns"])
        self.assertEqual(row["request_completion"],"incomplete");self.assertEqual(row["error_type"],"OSError")
        self.assertNotIn("password-body",json.dumps(row));self.assertNotIn("synthetic-cookie-secret",json.dumps(row))

    def test_duplicate_or_unobserved_callback_and_collapsed_headers_never_claim_match(self):
        for flags,expected in [({"duplicate":True},"duplicate_correlation_header"),({"callback":False},"headers_callback_unobserved")]:
            journal=JournalFixture(self.enrollment);session=self.client_session(**flags)
            self.assertEqual(client._request(session,"GET","/api/session",journal,block=1,browser=0,phase="measurement"),(False,200))
            row=journal.rows[0];self.assertIsNone(row["response_claim"]);self.assertEqual(row["response_claim_parse"],expected)
        response=SimpleNamespace(headers={"X-Lab02-Proof-Version":"3"})
        self.assertEqual(client._header_claim(response,self.enrollment["server_producer_id"],self.enrollment["producer_enrollment_canonical_sha256"]),(None,"header_multiplicity_unavailable"))

    def test_raw_wall_clock_jump_is_preserved_and_never_retimed_from_request_matches(self):
        class Clock:
            wall=10_000_000_000;mono=0
            def time_ns(self):self.wall-=1_000_000;return self.wall
            def monotonic_ns(self):self.mono+=1000;return self.mono
        journal=JournalFixture(self.enrollment);session=self.client_session()
        with patch.object(client,"time",Clock()):
            self.assertEqual(client._request(session,"GET","/api/session",journal,block=1,browser=0,phase="measurement"),(True,200))
        row=journal.rows[0]
        self.assertLess(row["body_complete_wall_ns"],row["invoke_wall_ns"])
        self.assertGreater(row["body_complete_monotonic_ns"],row["invoke_monotonic_ns"])
        self.assertNotIn("fitted_offset",row);self.assertNotIn("received_epoch",row)

    def test_invalid_source_enrollment_and_arbitrary_payload_fields_refuse(self):
        bad=copy.deepcopy(self.metadata);bad["schema_version"]=2
        with self.assertRaises(ValueError):source.validate_enrollment(bad)
        bad=copy.deepcopy(self.enrollment);bad["own_principal"]="other/admin"
        with self.assertRaises(ValueError):client.validate_enrollment(bad)
        journal=client.Journal(self.root/"private.jsonl",self.enrollment,offline_identity={"fixture":True});self.addCleanup(journal.close)
        with self.assertRaisesRegex(ValueError,"arbitrary fields"):
            journal.record({"password":"synthetic-secret"})

    def test_private_credential_rejects_public_readable_mode_while_CA_may_be_readable(self):
        class ProtectedPath:
            mode=0o100644;parents=()
            def is_absolute(self):return True
            def resolve(self,**_):return self
            def lstat(self):return SimpleNamespace(st_mode=self.mode,st_nlink=1,st_uid=1000,st_size=2)
            def read_bytes(self):return b'{}'
        path=ProtectedPath()
        with patch.object(client,"Path",return_value=path):
            self.assertEqual(client._protected(path,owner=1000,maximum=8),b'{}')
            with self.assertRaisesRegex(ValueError,"custody"):
                client._protected(path,owner=1000,maximum=8,private=True)
            path.mode=0o100600
            self.assertEqual(client._protected(path,owner=1000,maximum=8,private=True),b'{}')

    def test_staged_immutable_subtree_and_CLI_help_need_no_service_activation(self):
        staged=self.root/"release-v3";staged.mkdir();legacy=staged/"legacy-v2";legacy.mkdir()
        shutil.copy2(V3/"request_response_correlation_v3.py",staged/"request_response_correlation_v3.py")
        shutil.copy2(V3/"corporate_api_v3.py",staged/"corporate_api_v3.py")
        names={"base":"corporate_api_base.py","wrapper":"corporate_api_v2.py","contract":"api_contract.py","authz":"authz_context.py"}
        for kind,path in source.legacy_source_paths().items():shutil.copy2(path,legacy/names[kind])
        spec=importlib.util.spec_from_file_location("correlation_v3_staged_fixture",staged/"request_response_correlation_v3.py")
        module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module
        self.addCleanup(sys.modules.pop,spec.name,None);spec.loader.exec_module(module)
        self.assertEqual(module.source_pins(),source.source_pins())
        self.assertEqual(module.load_legacy().source_hashes(),source.LEGACY_PINS)
        result=subprocess.run([sys.executable,"-B",str(staged/"corporate_api_v3.py"),"--help"],capture_output=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr.decode());self.assertIn(b"--case-id",result.stdout)
        with (legacy/"corporate_api_base.py").open('ab') as stream:stream.write(b'\n# tamper fixture\n')
        with self.assertRaisesRegex(ValueError,"digest mismatch"):module.load_legacy()

    def test_frozen_scheduler_private_globals_leave_original_module_unchanged(self):
        original=client.load_scheduler();before={name:getattr(original,name) for name in ("_request","_run_browser","run_block","ROOT")}
        namespace=client.scheduler_namespace()
        self.assertIs(namespace["_request"],client._request)
        self.assertIs(namespace["run_block"].__globals__,namespace)
        self.assertIs(namespace["_run_browser"].__globals__,namespace)
        self.assertIs(namespace["run_block"].__kwdefaults__["gate"],namespace["_gate"])
        self.assertIsNot(namespace["run_block"].__kwdefaults__,original.run_block.__kwdefaults__)
        self.assertIs(original.run_block.__kwdefaults__["gate"],original._gate)
        self.assertEqual(namespace["RATES"],(5,20,5,1,1,5,1,20,20))
        self.assertEqual({name:getattr(original,name) for name in before},before)
        self.assertEqual(source.sha(Path(original.__file__).read_bytes()),client.FROZEN_SCHEDULER_SHA256)


if __name__=="__main__":unittest.main()
