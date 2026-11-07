"""Material backend boundaries with explicit software-only credentials."""
import base64
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
import uuid

HERE=Path(__file__).resolve().parents[1]/'deployment/corporate-cohort-v4'
sys.path.insert(0,str(HERE))
import cohort_plan_v4 as planner
import actor_provisioning_v4 as backend

class ActorProvisioningV4Tests(unittest.TestCase):
 @classmethod
 def setUpClass(cls):
  cls.plan=planner.generate_plan(plan_id='01f4bea6-5735-4c07-890a-f3ae2c0e29ee',resource_contract_pins={k:'a'*64 for k in planner.RESOURCE_FIELDS})
  cls.request=backend.request_from_plan(cls.plan,source_boots={k:str(uuid.uuid4())for k in('EVE','USERS','INTERNAL')},native_CA_public_sha256='b'*64,LDAP_config_raw_sha256='c'*64)
 def private_wire(self,request=None):
  r=request or self.request
  return backend.canonical({'kind':'private_DEV_password_stdin_v4','credentials':[{'actor_id':a['actor_id'],'principal':a['principal'],'password':'explicit-software-password-'+a['actor_id']}for a in r['actors']if a['channel']=='HTTP']})
 def test_exact_DEV_material_topology_no_formal_actor_request(self):
  self.assertEqual(len(self.request['actors']),34);self.assertEqual(sum(a['channel']=='HTTP'for a in self.request['actors']),22);self.assertEqual(sum(a['channel']=='native'for a in self.request['actors']),12)
  DEV={a['actor_id']for c in self.plan['components']if c['partition']=='development'for a in c['actors']};formal={a['actor_id']for c in self.plan['components']if c['partition']!='development'for a in c['actors']};self.assertEqual({a['actor_id']for a in self.request['actors']},DEV);self.assertFalse(DEV&formal)
 def test_reduced_quota_formal_partition_role_code_and_reuse_refused(self):
  for mutate in(lambda r:r['actors'].pop(),lambda r:r.update(partition='test'),lambda r:r['actors'][0].update(principal='attacker_q3'),lambda r:r['actors'][0].update(approved_role='q5'),lambda r:r['actors'][1].update(credential_root_id=r['actors'][0]['credential_root_id'])):
   r=copy.deepcopy(self.request);mutate(r)
   with self.assertRaises(backend.ProvisionError):backend.validate_request(r)
 def test_missing_wrong_actor_or_reused_secret_cannot_create_delta(self):
  v=json.loads(self.private_wire());v['credentials'].pop()
  with self.assertRaises(backend.ProvisionError):backend.private_delta(self.request,backend.canonical(v))
  v=json.loads(self.private_wire());v['credentials'][0]['principal']='other_user'
  with self.assertRaises(backend.ProvisionError):backend.private_delta(self.request,backend.canonical(v))
  v=json.loads(self.private_wire());v['credentials'][1]['password']=v['credentials'][0]['password']
  with self.assertRaises(backend.ProvisionError):backend.private_delta(self.request,backend.canonical(v))
 def test_salted_LDAP_delta_verifies_each_password_without_plaintext(self):
  wire=self.private_wire();delta,passwords=backend.private_delta(self.request,wire);entries=backend.directory_entries(delta);self.assertEqual(len(entries),22)
  for a in self.request['actors']:
   if a['channel']!='HTTP':continue
   secret=passwords[a['actor_id']];self.assertNotIn(secret.encode(),delta);dn='uid='+a['principal']+',ou=people,dc=lab,dc=test';encoded=entries[dn]['userpassword'][0];self.assertTrue(encoded.startswith(b'{SSHA}'));raw=base64.b64decode(encoded[6:],validate=True);self.assertEqual(raw[:20],hashlib.sha1(secret.encode()+raw[20:]).digest());self.assertGreaterEqual(len(raw[20:]),16)
  second,_=backend.private_delta(self.request,wire);self.assertNotEqual(delta,second)
 def test_private_batch_repr_cannot_leak_and_exchange_is_explicit(self):
  rows=json.loads(self.private_wire())['credentials'];value=backend.PrivatePasswordBatch(rows)
  self.assertNotIn(rows[0]['password'],repr(value));self.assertNotIn(rows[0]['password'],str(value))
  with self.assertRaises(TypeError):json.dumps(value)
  wire=value.encode_for_authenticated_management_stdin();self.assertEqual(json.loads(wire)['credentials'],rows);value.clear();self.assertEqual(json.loads(value.encode_for_authenticated_management_stdin())['credentials'],[])
 def test_HTTP_credentials_match_existing_client_scope_native_keys_holder_local(self):
  for a in self.request['actors']:
   root=backend.actor_root(a)
   self.assertEqual(root.name,a['actor_id']);self.assertTrue(root.as_posix().startswith('/home/lab02/.config/'))
   if a['channel']=='HTTP':self.assertEqual(root.parent.name,'lab02-corporate-cohort-v3')
   else:self.assertEqual(root.parent.name,'lab02-corporate-cohort-v4')
 def test_LDIF_preserves_users_and_only_allows_root_context_CSN_to_advance(self):
  before=backend.directory_entries(b'dn: dc=lab,dc=test\nobjectClass: domain\ncontextCSN: old\n\ndn: uid=alice,ou=people,dc=lab,dc=test\nuid: alice\nuserPassword: fixture-hash\n\n')
  after=copy.deepcopy(before);after['dc=lab,dc=test']['contextcsn']=[b'new'];backend.old_directory_preserved(before,after)
  after['uid=alice,ou=people,dc=lab,dc=test']['userpassword']=[b'changed']
  with self.assertRaises(backend.ProvisionError):backend.old_directory_preserved(before,after)
  after=copy.deepcopy(before);del after['uid=alice,ou=people,dc=lab,dc=test']
  with self.assertRaises(backend.ProvisionError):backend.old_directory_preserved(before,after)
 def test_LDIF_external_reference_duplicate_DN_and_bad_fold_refused(self):
  for raw in(b'dn: dc=lab,dc=test\nuserPassword:< file:///secret\n\n',b'dn: dc=lab,dc=test\n\ndn: dc=lab,dc=test\n\n',b' folded-without-header\n'):
   with self.assertRaises(backend.ProvisionError):backend.directory_entries(raw)
 def test_import_and_metadata_validation_do_not_authorize_host_operations(self):
  self.assertEqual(backend.validate_request(self.request),self.request)
  # This actual host is not a provisioned lab guest with the reserved boot.
  with self.assertRaises((backend.ProvisionError,FileNotFoundError)):
   backend.host_guard('USERS','00000000-0000-4000-8000-000000000001')

if __name__=='__main__':unittest.main()
