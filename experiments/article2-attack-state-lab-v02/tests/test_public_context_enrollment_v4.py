"""Fresh public context metadata with genuine signed SOFTWARE registry fixtures."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/'deployment/corporate-cohort-v4'),str(Path(__file__).parent)]
import public_context_enrollment_v4 as builder
import public_context_v4 as context
import test_api_capture_admission_v3 as signed


class PublicContextEnrollmentV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):signed.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):signed.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.f=signed.APICaptureAdmissionV3Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.registry=self.f.fixture.registry
        subjects=[dict(s) for s in self.registry.subjects.values()]
        self.catalog={'kind':'actual_public_LDAP_IAM_catalog_pending_fresh_source_enrollment_v4',
            'active_context_enrollment_created':False,'native_IAM_subjects':[],
            'source_read_receipt_sha256_raw':'a'*64,'observed_public_registry_subjects':subjects,
            'observed_LDAP_entries':[{'uid':s['identifier'],'entryUUID':'12345678-1234-4234-8234-123456789abc',
                                      'description':['controlled employee_like actor']} for s in subjects],
            'IAM_subjects':[{'business_role':'unused-private-value-never-read'}]}
        self.end=min(t['valid_until_epoch'] for t in self.registry.tickets)-1
        self.available=self.registry.issued_epoch+1
        self.sources=[{'source_family':'api','source_epoch':{'asset_id':'INTERNAL',
            'boot_id':self.f.fixture.meta['boot_id'],'producer_id':self.f.fixture.meta['producer_id']},
            'target_scope_id':'DMZ.API','activation_receipt_sha256':'b'*64,
            'activation_completed_reference_epoch':self.available-1}]

    def build(self,**kw):
        raw=context.canonical(self.catalog)+b'\n'
        args=dict(catalog_raw=raw,expected_catalog_raw_sha256=hashlib.sha256(raw).hexdigest(),
            API_registry=self.registry,publication_receipt_sha256='c'*64,source_bindings=self.sources,
            enrollment_id='new-public-epoch-fixture',reference_clock_id='reference-clock',
            available_at_reference_epoch=self.available,valid_until_reference_epoch=self.end,
            source_authority_not_after_epoch=self.end)
        args.update(kw);return builder.build_public_context_enrollment(**args)

    def test_public_roles_are_reparsed_and_new_registry_basis_and_native_unknown_are_preserved(self):
        result=self.build();raw=result['enrollment_raw'];basis=result['public_IAM_basis_raw']
        loaded=context.load_public_enrollment(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest()).record()
        self.assertTrue(all(r['business_role']=='employee_like' for r in loaded['IAM_subjects']))
        self.assertTrue(all(r['registry_sha256']==self.registry.registry_sha256 for r in loaded['IAM_subjects']))
        self.assertTrue(all(r['public_metadata_receipt_sha256']==hashlib.sha256(basis).hexdigest() for r in loaded['IAM_subjects']))
        self.assertIsNone(json.loads(basis)['native_business_role_without_public_IAM_basis'])
        self.assertFalse(json.loads(basis)['source_or_root_authority_authenticated_by_builder'])

    def test_plain_registry_or_changed_subject_inventory_cannot_rebind_IAM(self):
        with self.assertRaisesRegex(ValueError,'genuine_signed_public'):
            self.build(API_registry={'subjects':self.catalog['observed_public_registry_subjects']})
        self.catalog['observed_public_registry_subjects'][0]['principal_id']='other-registry-alias'
        with self.assertRaisesRegex(ValueError,'preserve_exact_observed'):
            self.build()

    def test_future_activation_and_extended_authority_horizon_are_refused(self):
        self.sources[0]['activation_completed_reference_epoch']=self.available+1
        with self.assertRaisesRegex(ValueError,'cannot_precede_actual'):
            self.build()
        self.sources[0]['activation_completed_reference_epoch']=self.available-1
        with self.assertRaisesRegex(ValueError,'exceeds_signed_authority'):
            self.build(valid_until_reference_epoch=self.end+100,source_authority_not_after_epoch=self.end+100)

    def test_pin_change_and_duplicate_source_scopes_do_not_create_enrollment(self):
        with self.assertRaisesRegex(ValueError,'catalog_pin'):
            self.build(expected_catalog_raw_sha256='0'*64)
        self.sources.append(copy.deepcopy(self.sources[0]))
        with self.assertRaisesRegex(context.ContextError,'duplicate_public_service'):
            self.build()


if __name__=='__main__':unittest.main()
