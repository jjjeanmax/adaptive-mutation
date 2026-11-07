"""Observed native64hex and API UUID namespaces stay distinct and exact."""
from pathlib import Path
import sys
import unittest
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/corporate-cohort-v4'))
import cohort_plan_v4 as plan
import execution_contract_v4b as contract
import outcome_oracle_v4b as oracle

class SessionNamespaceTests(unittest.TestCase):
    def receipt(self,asset='INTERNAL',sid=None):
        return {'schema_version':4,'kind':'independent_actual_outcome_oracle_receipt_v4','component_id':str(uuid.uuid4()),'actor_id':str(uuid.uuid4()),'entity':{'source_asset':asset,'source_boot_id':str(uuid.uuid4()),'source_producer_id':str(uuid.uuid4()),'actual_server_session_id':sid or'45371fe71bf0ff78b9dc964184694ee4c27ed288b14c1cc41824be8d71621e15','target_scope':asset,'reference_clock_id':'software-reference-clock'},'criterion':'same_child_bounded_fixture_read_completed','actual_outcome':'complete','reviewed_role':'progression','occurrence_bracket':[100.,101.],'received_epoch':105.,'source_receipt_sha256':'a'*64,'clock_receipt_sha256':'b'*64,'role_review_sha256':'c'*64,'linkage_receipt_sha256':'d'*64,'seeded_foothold_receipt_sha256':None,'complete_session_roster_receipt_sha256':None}
    def test_actual_native_format_is_preserved_not_coerced_to_UUID(self):
        for asset in('DMZ','INTERNAL'):
            v=self.receipt(asset);original=v['entity']['actual_server_session_id'];self.assertTrue(contract.oracle_receipt_schema(v)['schema_valid']);self.assertEqual(v['entity']['actual_server_session_id'],original)
        self.assertIs(oracle.contract,contract)
    def test_wrong_native_namespace_or_noncanonical_bytes_are_refused(self):
        for sid in(str(uuid.uuid4()),'a'*63,'A'*64,'g'*64,'a'*64+'\n'):
            with self.assertRaises(ValueError):contract.oracle_receipt_schema(self.receipt(sid=sid))
    def test_API_keeps_original_UUID_boundary(self):
        self.assertTrue(contract.oracle_receipt_schema(self.receipt('DMZ.API',str(uuid.uuid4())))['schema_valid'])
        with self.assertRaises(ValueError):contract.oracle_receipt_schema(self.receipt('DMZ.API'))
    def test_boot_and_producer_still_require_UUID(self):
        for key in('source_boot_id','source_producer_id'):
            v=self.receipt();v['entity'][key]='a'*64
            with self.assertRaises(ValueError):contract.oracle_receipt_schema(v)
    def test_schema_never_approves_truth_without_independent_review(self):
        v=self.receipt();raw=plan.canonical(v);result=contract.reviewed_phase_entry(raw,expected_sha256=plan.sha(raw),independently_reviewed_receipt_hashes=frozenset());self.assertEqual(result['state'],'unknown')
    def test_complete_outcome_still_cannot_be_future(self):
        v=self.receipt();v['received_epoch']=50
        with self.assertRaisesRegex(ValueError,'cannot_occur_after'):contract.oracle_receipt_schema(v)

if __name__=='__main__':unittest.main()
