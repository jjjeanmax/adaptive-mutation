"""Formal material metadata/primitive boundaries; no actual actor or host action."""
import ast
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
import uuid

HERE=Path(__file__).resolve().parents[1]/'deployment/corporate-cohort-v4'
sys.path.insert(0,str(HERE))
import actor_provisioning_v4 as dev
import cohort_plan_v4 as planner
import formal_actor_provisioning_v4 as formal


class FormalActorProvisioningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan=planner.generate_plan(plan_id='01f4bea6-5735-4c07-890a-f3ae2c0e29ee',
            resource_contract_pins={k:'a'*64 for k in planner.RESOURCE_FIELDS})
        cls.bindings=[]
        for component in cls.plan['components']:
            for actor in component['actors']:
                native=actor['channel']=='native';ident=actor['actor_id']
                cls.bindings.append({'actor_id':ident,'component_id':component['component_id'],
                    'public_receipt_raw_sha256':hashlib.sha256(('software-receipt-'+ident).encode()).hexdigest(),
                    'actual_principal':actor['opaque_principal'],'holder':'USERS','own_object_id':actor['own_object_id'],
                    'original_account_entry_uuid':None if native else str(uuid.uuid5(uuid.NAMESPACE_URL,'software-LDAP-'+ident)),
                    'native_public_key_sha256':hashlib.sha256(('software-SPKI-'+ident).encode()).hexdigest()if native else None,
                    'native_certificate_sha256':hashlib.sha256(('software-DER-'+ident).encode()).hexdigest()if native else None})

    def part_bindings(self,*parts):
        ids={a['actor_id']for c in self.plan['components']if c['partition']in parts for a in c['actors']}
        return copy.deepcopy([b for b in self.bindings if b['actor_id']in ids])

    def request(self,part='train',prior=None):
        if prior is None:prior=self.part_bindings('development',*formal.PARTS[:formal.PARTS.index(part)])
        return formal.request_from_plan(self.plan,partition=part,
            expected_plan_canonical_sha256=formal.sha(formal.canonical(self.plan)),
            source_boots={k:str(uuid.uuid5(uuid.NAMESPACE_URL,'software-boot-'+k))for k in('EVE','USERS','INTERNAL')},
            native_CA_public_sha256='b'*64,LDAP_config_raw_sha256='c'*64,
            prior_actual_bindings=prior,expected_prior_bindings_canonical_sha256=formal.sha(formal.canonical(prior)))

    def wire(self,request):
        return dev.canonical({'kind':'private_formal_password_stdin_v4','plan_id':request['plan_id'],
            'partition':request['partition'],'credentials':[{'actor_id':a['actor_id'],'principal':a['principal'],
            'password':'software-only-password-'+a['actor_id']}for a in request['actors']if a['channel']=='HTTP']})

    def test_exact_four_chronological_parts_have_36_roots_63_HTTP_36_native(self):
        actors=set();resources=set()
        for number,part in enumerate(formal.PARTS):
            r=self.request(part);self.assertEqual(r['partition'],part)
            self.assertEqual((r['component_count'],len(r['actors'])),(36,99))
            self.assertEqual(sum(a['channel']=='HTTP'for a in r['actors']),63)
            self.assertEqual(sum(a['channel']=='native'for a in r['actors']),36)
            self.assertEqual(len(r['freshness_exclusion']['actor_ids']),34+99*number)
            self.assertEqual(len(r['freshness_exclusion']['component_ids']),12+36*number)
            self.assertFalse(actors.intersection(a['actor_id']for a in r['actors']))
            self.assertFalse(resources.intersection(a['own_object_id']for a in r['actors']if a['channel']=='HTTP'))
            actors.update(a['actor_id']for a in r['actors']);resources.update(a['own_object_id']for a in r['actors']if a['channel']=='HTTP')
        self.assertEqual((len(actors),len(resources)),(396,252))

    def test_prior_actual_inventory_must_include_DEV_and_every_earlier_part(self):
        prior=self.part_bindings('development','train')
        with self.assertRaises(dev.ProvisionError):self.request('calibration',prior=prior[:-1])
        older=next(b for b in prior if b['original_account_entry_uuid']is not None)
        current=next(b for b in prior if b['actor_id']in {a['actor_id']for c in self.plan['components']if c['partition']=='train'for a in c['actors']}and b['original_account_entry_uuid']is not None)
        current['original_account_entry_uuid']=older['original_account_entry_uuid']
        with self.assertRaises(dev.ProvisionError):self.request('calibration',prior=prior)
        r=self.request();bad=copy.deepcopy(r);bad['freshness_exclusion']['prior_bindings_canonical_sha256']='z'*64
        with self.assertRaises(dev.ProvisionError):formal.validate_request(bad)

    def test_closed_counts_roles_and_old_component_credential_or_resource_refused(self):
        r=self.request()
        changes=(lambda x:x.update(partition='development'),lambda x:x.update(component_count=True),
            lambda x:x['actors'].pop(),lambda x:x.update(unreviewed_extra=True),
            lambda x:x['actors'][0].update(component_id=x['freshness_exclusion']['component_ids'][0]),
            lambda x:x['actors'][0].update(credential_root_id=x['freshness_exclusion']['credential_root_ids'][0]),
            lambda x:x['actors'][0].update(principal=x['freshness_exclusion']['principals'][0]),
            lambda x:next(a for a in x['actors']if a['channel']=='HTTP').update(own_object_id=x['freshness_exclusion']['owned_object_ids'][0]),
            lambda x:x['actors'][0].update(approved_role='q3'),lambda x:x['actors'][0].update(actor_id=x['actors'][0]['credential_root_id']))
        for change in changes:
            value=copy.deepcopy(r);change(value)
            with self.subTest(change=change),self.assertRaises(dev.ProvisionError):formal.validate_request(value)

    def test_pinned_AST_literal_templates_do_not_mutate_DEV_functions_or_globals(self):
        before={name:getattr(dev,name)for name in formal.PRIMITIVE_AST_SHA}
        original_file=Path(dev.__file__).read_bytes();original_validator=dev.validate_request;original_root=dev.actor_root
        sources=formal.primitive_sources()
        self.assertEqual(set(sources),set(formal.PRIMITIVE_AST_SHA))
        self.assertIn("'lab02-FORMAL-materials-'",sources['internal_apply_directory_and_resources'])
        self.assertIn("request['partition']",sources['eve_sign_native_CSRs'])
        for part in formal.PARTS:
            r=self.request(part);operations=formal._backend(r)
            self.assertEqual(set(operations),{'holder','directory','signer','installer'})
            for operation in operations.values():
                self.assertIsNot(operation.__globals__,vars(dev))
                self.assertIs(operation.__globals__['validate_request'],formal.validate_request)
                for actor in r['actors']:
                    root=operation.__globals__['actor_root'](actor)
                    self.assertEqual(root.as_posix(),'/home/lab02/.config/lab02-corporate-formal-v4/'+r['plan_id']+'/'+part+'/'+actor['actor_id'])
        self.assertEqual(Path(dev.__file__).read_bytes(),original_file)
        self.assertEqual(hashlib.sha256(original_file).hexdigest(),formal.DEV_SHA)
        self.assertIs(dev.validate_request,original_validator);self.assertIs(dev.actor_root,original_root)
        for name,value in before.items():self.assertIs(getattr(dev,name),value)
        bad=dict(formal.PRIMITIVE_AST_SHA,holder_prepare='0'*64)
        with patch.object(formal,'PRIMITIVE_AST_SHA',bad),self.assertRaises(dev.ProvisionError):formal.primitive_sources()

    def test_63_private_credentials_have_salted_LDAP_hashes_and_part_bound_stdin(self):
        r=self.request();wire=self.wire(r);delta,passwords=formal.private_delta(r,wire)
        entries=dev.directory_entries(delta);self.assertEqual(len(entries),63)
        for actor in r['actors']:
            if actor['channel']!='HTTP':continue
            password=passwords[actor['actor_id']];self.assertNotIn(password.encode(),delta)
            encoded=entries['uid='+actor['principal']+',ou=people,'+dev.SUFFIX]['userpassword'][0]
            raw=base64.b64decode(encoded[6:],validate=True)
            self.assertEqual(raw[:20],hashlib.sha1(password.encode()+raw[20:]).digest())
        value=json.loads(wire);value['partition']='calibration'
        with self.assertRaises(dev.ProvisionError):formal.private_delta(r,dev.canonical(value))
        value=json.loads(wire);value['credentials'][0]['password']=value['credentials'][1]['password']
        with self.assertRaises(dev.ProvisionError):formal.private_delta(r,dev.canonical(value))
        batch=formal.PrivateFormalPasswordBatch(r,json.loads(wire)['credentials'])
        self.assertNotIn(json.loads(wire)['credentials'][0]['password'],repr(batch))
        self.assertEqual(json.loads(batch.encode_for_authenticated_management_stdin())['partition'],'train')
        batch.clear();self.assertEqual(json.loads(batch.encode_for_authenticated_management_stdin())['credentials'],[])

    def test_AST_pins_accept_empty_type_params_representation_from_older_Python(self):
        tree=ast.parse(Path(dev.__file__).read_text())
        for node in tree.body:
            if not isinstance(node,ast.FunctionDef)or node.name not in formal.PRIMITIVE_AST_SHA:continue
            older=copy.deepcopy(node)
            for item in ast.walk(older):
                if getattr(item,'type_params',None)==[]:delattr(item,'type_params')
            self.assertEqual(formal._primitive_ast_sha(node),formal.PRIMITIVE_AST_SHA[node.name])
            self.assertEqual(formal._primitive_ast_sha(older),formal.PRIMITIVE_AST_SHA[node.name])

    def test_actual_part_bindings_refuse_prior_LDAP_or_key_even_when_plan_is_fresh(self):
        r=self.request();bindings=self.part_bindings('train')
        report=formal.validate_actual_part_bindings(self.plan,r,bindings,expected_bindings_canonical_sha256=formal.sha(formal.canonical(bindings)))
        self.assertEqual((report['actor_count'],report['component_count']),(99,36))
        self.assertFalse(report['receipt_authority_or_statistical_independence_attested'])
        for field,key in(('original_account_entry_uuid','LDAP_entry_UUIDs'),('native_public_key_sha256','native_SPKI_sha256'),('native_certificate_sha256','native_DER_sha256')):
            value=copy.deepcopy(bindings);next(b for b in value if b[field]is not None)[field]=r['freshness_exclusion'][key][0]
            with self.subTest(field=field),self.assertRaises(dev.ProvisionError):
                formal.validate_actual_part_bindings(self.plan,r,value,expected_bindings_canonical_sha256=formal.sha(formal.canonical(value)))

    def test_request_component_graft_cannot_pass_actual_plan_binding_validation(self):
        r=self.request();left=next(a for a in r['actors']if a['channel']=='HTTP')
        right=next(a for a in r['actors']if a['channel']=='HTTP'and a['approved_role']==left['approved_role']and a['component_id']!=left['component_id'])
        left['component_id'],right['component_id']=right['component_id'],left['component_id']
        # Topology alone is consistent, but exact reserved ownership is not.
        formal.validate_request(r);bindings=self.part_bindings('train')
        with self.assertRaisesRegex(dev.ProvisionError,'actor_ownership_differs'):
            formal.validate_actual_part_bindings(self.plan,r,bindings,expected_bindings_canonical_sha256=formal.sha(formal.canonical(bindings)))

    def test_old_native_CSR_key_is_refused_before_signing_or_directory_creation(self):
        r=self.request();rows=[]
        for actor in r['actors']:
            if actor['channel']!='native':continue
            raw=('explicit-software-CSR-'+actor['actor_id']).encode()
            rows.append({'actor_id':actor['actor_id'],'principal':actor['principal'],'channel':'native',
                'CSR_base64':base64.b64encode(raw).decode(),'CSR_raw_sha256':formal.sha(raw)})
        public={'plan_id':r['plan_id'],'partition':r['partition'],'actors':rows};signer=Mock()
        key=b'explicit-software-old-public-SPKI';r['freshness_exclusion']['native_SPKI_sha256'][0]=formal.sha(key)
        with patch.object(formal,'_backend',return_value={'signer':signer}),patch.object(dev,'host_guard'),patch.object(dev,'command',side_effect=[b'public-key',key]):
            with self.assertRaisesRegex(dev.ProvisionError,'before_signing'):
                formal.eve_sign_native_CSRs(r,public,CA_certificate='/unused-public-CA',CA_private_key='/unused-local-key')
        signer.assert_not_called()

    def test_import_request_and_template_preparation_cannot_authorize_this_host(self):
        r=self.request();self.assertEqual(formal.validate_request(r),r)
        formal._backend(r)
        with self.assertRaises((dev.ProvisionError,FileNotFoundError)):
            formal.holder_prepare(r)


if __name__=='__main__':unittest.main()
