"""Constructed ordinary ENRICHED audit.log fixtures WITHOUT synthetic EOE.

These boundary/receipt tests are not actual Linux audit captures. The frozen
EOE-only prototype remains in Git history; the new contract explicitly proves
required positive records, not completeness of a kernel event or all traffic.
"""
import copy
import unittest

from tests import test_native_v3_proof as fixture_module

c=fixture_module.c
capture=fixture_module.capture
evidence=fixture_module.evidence
T=fixture_module.T


class NativePositiveRecordsV3aTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture_module.NativeV3ProofTests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture_module.NativeV3ProofTests.tearDownClass()
    def setUp(self):
        self.f=fixture_module.NativeV3ProofTests("runTest");self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.audit={}
        for asset,raw in self.f.audits.items():
            # Explicitly constructed file format, never a rewritten real log.
            rows=[]
            for row in raw.splitlines(keepends=True):
                if row.startswith(b"type=EOE "):continue
                if row.startswith(b"type=SYSCALL "):row=row[:-1]+b'\x1dARCH=x86_64 UID="lab02data"\n'
                rows.append(row)
            self.audit[asset]=b"".join(rows)
        self.clocks=self.f.clocks(when=T+2.6)
    def snapshot(self,asset,raw=None):return self.f.snapshot(asset,audit=self.audit[asset]if raw is None else raw)
    def batch(self,sequence):return self.f.batch(self.f.series(sequence),self.clocks)
    @staticmethod
    def activity(value,operation):return next(event for event in value["events"]if event["fact"]and event["fact"]["operation"]==operation)

    def test_ordinary_ENRICHED_no_EOE_admits_only_selected_positive_records(self):
        value=self.batch([("DMZ",self.snapshot("DMZ"),T+2.1),("INTERNAL",self.snapshot("INTERNAL"),T+2.2)]).authorized_record()
        self.assertFalse(value["pending"]);self.assertNotIn(b"type=EOE",b"".join(self.audit.values()))
        self.assertTrue(any(event["fact"]and event["fact"]["operation"]=="collection_action"for event in value["events"]))
        for event in value["events"]:
            self.assertEqual(event["proof"]["kernel_proof_contract"],capture.KERNEL_PROOF_CONTRACT)
            self.assertFalse(event["proof"]["whole_audit_event_completeness_claimed"])
            for record in event["proof"]["prerequisites"]:
                if "audit_id"not in record:continue
                self.assertIn(record["record_type"],{"SYSCALL","EXECVE","SOCKADDR","PATH"})
                raw=self.audit[record["asset_id"]]
                start,end=record["absolute_byte_start"]-500,record["absolute_byte_end"]-500
                self.assertEqual(record["raw_sha256"],c.sha(raw[start:end]))

    def test_late_required_PATH_uses_its_own_receipt_not_early_SYSCALL_receipt(self):
        raw=self.audit["INTERNAL"];path=next(row for row in raw.splitlines(keepends=True)if row.startswith(b"type=PATH "))
        early=raw.replace(path,b"");late=early+path
        value=self.batch([("INTERNAL",self.snapshot("INTERNAL",early),T+2.1),("INTERNAL",self.snapshot("INTERNAL",late),T+4)]).authorized_record()
        event=self.activity(value,"collection_action")
        self.assertEqual(event["raw_receipt_epoch"],T+2.1);self.assertEqual(event["proof_complete_epoch"],T+4)
        refs=event["proof"]["prerequisites"]
        self.assertTrue(all(ref["raw_receipt_epoch"]==T+4 for ref in refs if ref.get("record_type")=="PATH"))
        self.assertTrue(all(ref["raw_receipt_epoch"]==T+2.1 for ref in refs if ref.get("audit_id","").endswith(":14")and ref.get("record_type")=="SYSCALL"))

    def test_late_EXECVE_companion_retains_early_execution_SYSCALL_receipt(self):
        raw=self.audit["INTERNAL"];position=raw.index(b"type=EXECVE ");early=raw[:position]
        first=self.batch([("INTERNAL",self.snapshot("INTERNAL",early),T+2.1)]).authorized_record()
        self.assertFalse(first["events"]);self.assertTrue(first["pending"])
        value=self.batch([("INTERNAL",self.snapshot("INTERNAL",early),T+2.1),("INTERNAL",self.snapshot("INTERNAL",raw),T+4)]).authorized_record()
        event=self.activity(value,"execution_context");self.assertEqual(event["proof_complete_epoch"],T+4)
        refs=[ref for ref in event["proof"]["prerequisites"]if ref.get("audit_id","").endswith(":12")]
        self.assertTrue(refs)
        self.assertTrue(all(ref["raw_receipt_epoch"]==T+2.1 for ref in refs if ref["record_type"]=="SYSCALL"))
        self.assertTrue(all(ref["raw_receipt_epoch"]==T+4 for ref in refs if ref["record_type"]=="EXECVE"))

    def test_late_optional_PROCTITLE_is_idempotent_and_does_not_change_used_proof(self):
        raw=self.audit["INTERNAL"];extra=f"type=PROCTITLE msg=audit({T+.846:.3f}:15): proctitle=6e61746976652d763361\n".encode()
        early=self.batch([("INTERNAL",self.snapshot("INTERNAL",raw),T+2.1)])
        late=self.batch([("INTERNAL",self.snapshot("INTERNAL",raw),T+2.1),("INTERNAL",self.snapshot("INTERNAL",raw+extra),T+4)])
        self.assertEqual(early.authorized_record()["events"],late.authorized_record()["events"])
        provider=evidence.NativeV3AsOfAdmission(self.f.enrollment());output=provider.ingest(early,admitted_at_epoch=T+2.7)
        original=[event.authorized_record()for event in output]
        self.assertEqual(provider.ingest(late,admitted_at_epoch=T+4.1),())
        self.assertEqual(original,[event.authorized_record()for event in output])

    def test_late_duplicate_or_conflicting_required_records_refuse_new_suffix(self):
        raw=self.audit["INTERNAL"]
        early=self.batch([("INTERNAL",self.snapshot("INTERNAL",raw),T+2.1)])
        provider=evidence.NativeV3AsOfAdmission(self.f.enrollment());output=provider.ingest(early,admitted_at_epoch=T+2.7)
        saved=[event.authorized_record()for event in output]
        variants=[next(row for row in raw.splitlines(keepends=True)if row.startswith(b"type=SYSCALL ")),
            next(row for row in raw.splitlines(keepends=True)if row.startswith(b"type=EXECVE ")).replace(b'a4="7"',b'a4="8"'),
            next(row for row in raw.splitlines(keepends=True)if row.startswith(b"type=SOCKADDR ")),
            next(row for row in raw.splitlines(keepends=True)if row.startswith(b"type=PATH ")).replace(b"inode=99",b"inode=999")]
        for extra in variants:
            with self.subTest(extra=extra.split(b" ",1)[0]),self.assertRaisesRegex(ValueError,"conflicting|duplicate"):
                self.batch([("INTERNAL",self.snapshot("INTERNAL",raw),T+2.1),("INTERNAL",self.snapshot("INTERNAL",raw+extra),T+4)])
        self.assertEqual(saved,[event.authorized_record()for event in output])

    def test_partial_required_line_is_unavailable_until_original_newline_arrives(self):
        raw=self.audit["INTERNAL"];path=next(row for row in raw.splitlines(keepends=True)if row.startswith(b"type=PATH "))
        prefix=raw.replace(path,b"");early=prefix+path[:len(path)//2];complete=prefix+path
        value=self.batch([("INTERNAL",self.snapshot("INTERNAL",early),T+2.1),("INTERNAL",self.snapshot("INTERNAL",complete),T+4)]).authorized_record()
        event=self.activity(value,"collection_action")
        self.assertEqual(event["proof_complete_epoch"],T+4)
        self.assertTrue(all(record["raw_receipt_epoch"]==T+4 for record in event["proof"]["prerequisites"]if record.get("record_type")=="PATH"))

    def test_old_EOE_only_profile_capture_or_missing_contract_cannot_be_relabelled(self):
        profile=copy.deepcopy(self.f.profile);config=profile["native_delegated_admission_v3"]
        config["kind"]="protected_native_delegated_admission_v3"
        with self.assertRaises(ValueError):evidence.verify_enrollment(profile,expected_profile_sha256=c.sha(c.canonical(profile)))
        profile=copy.deepcopy(self.f.profile);profile["native_delegated_admission_v3"].pop("kernel_proof_contract")
        with self.assertRaises(ValueError):evidence.verify_enrollment(profile,expected_profile_sha256=c.sha(c.canonical(profile)))
        snapshot=self.snapshot("INTERNAL");snapshot["kind"]="root_native_delegated_capture_v3"
        with self.assertRaises(ValueError):self.batch([("INTERNAL",snapshot,T+2.1)])

    def test_kernel_type_header_cannot_be_nested_inside_unrelated_message(self):
        syscall=next(row for row in self.audit["INTERNAL"].splitlines(keepends=True)if row.startswith(b"type=SYSCALL "))
        self.assertEqual(evidence.parse_audit(b"untrusted nested text "+syscall,500),[])
        self.assertTrue(evidence.parse_audit(b"node=INTERNAL "+syscall,500))


if __name__=="__main__":unittest.main()
