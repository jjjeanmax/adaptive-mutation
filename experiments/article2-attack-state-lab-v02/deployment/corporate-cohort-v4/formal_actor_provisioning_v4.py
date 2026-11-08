"""Formal-part material backend, prepared only; importing performs no actions.

Each formal part has 36 fresh component roots, 63 HTTP actors and 36 native
actors. This version retains the reviewed DEV custody/LDAP/DB/OpenSSL bodies in
an isolated function namespace; it never changes the frozen DEV module or its
validator. Host operations still require a separate actual root execution GO.
No source collection, phase label, model fit or statistical independence is
established by material creation or by the public receipts checked here.
"""
from __future__ import annotations

import ast
from collections import Counter
import copy
import hashlib
from pathlib import Path

import actor_provisioning_v4 as dev
import cohort_plan_v4 as planner

DEV_SHA='ca79ff9512839b639f60ce38d716e41710d0fe52121c3f1a1387bf182c640160'
KIND='root_reserved_formal_partition_actor_materials_v4'
PARTS=('train','calibration','policy','test')
BASE=Path('/home/lab02/.config/lab02-corporate-formal-v4')
FIELDS={'schema_version','kind','partition','plan_id','plan_canonical_sha256','component_count','actors',
    'source_boots','native_CA_public_sha256','LDAP_config_raw_sha256','freshness_exclusion'}
ACTOR_FIELDS={'actor_id','component_id','credential_root_id','principal','channel','approved_role','own_object_id'}
EXCLUSION_FIELDS={'prior_bindings_canonical_sha256','component_ids','credential_root_ids','actor_ids','principals','LDAP_entry_UUIDs',
    'native_SPKI_sha256','native_DER_sha256','owned_object_ids'}
PRIMITIVE_AST_SHA={
    'holder_prepare':'c2f235b2d2fca5fc41e3549a8cd9b830e645dc3f6df5a7c00bbdd66b201e75a4',
    'internal_apply_directory_and_resources':'676f9ebfe1259d5975e30469b5444a867ff31173b75a4dadb60878ddc00c8b68',
    'eve_sign_native_CSRs':'65dab9e56fde86259f326a9656c951ffa22662cddebd65a04579928bbf23d91b',
    'holder_install_native_certificates':'f5ca3432464a4e4f9087714674e951ec0394658be05805fafc9b65fe8fd3ff3b'}
PRIMITIVE_REWRITES={
    'holder_prepare':(),
    'internal_apply_directory_and_resources':(("('lab02-DEV-materials-'+request['plan_id'])",
        "('lab02-FORMAL-materials-'+request['plan_id']+'-'+request['partition'])",1),),
    'eve_sign_native_CSRs':(('==12','==36',2),
        ("('lab02-DEV-CSRs-'+request['plan_id'])","('lab02-FORMAL-CSRs-'+request['plan_id']+'-'+request['partition'])",1)),
    'holder_install_native_certificates':(("len(publication['actors'])==12","len(publication['actors'])==36",1),)}


def need(v,r):dev.need(v,r)
def canonical(v):return planner.canonical(v)
def sha(v):return hashlib.sha256(v).hexdigest()


def _pinned_dev():
    raw=Path(dev.__file__).read_bytes()
    need(sha(raw)==DEV_SHA,'frozen_DEV_material_backend_changed')
    return raw.decode()


def _exclusion(cohort,partition,prior_bindings,expected_digest):
    need(sha(canonical(prior_bindings))==expected_digest,'actual_prior_public_binding_inventory_changed')
    prior_parts=('development',)+PARTS[:PARTS.index(partition)]
    expected={a['actor_id']for c in cohort['components']if c['partition']in prior_parts for a in c['actors']}
    need(type(prior_bindings)is list and len(prior_bindings)==len(expected)and
         {b['actor_id']for b in prior_bindings}==expected,'complete_DEV_and_earlier_formal_material_inventory_required')
    for part in prior_parts:
        ids={a['actor_id']for c in cohort['components']if c['partition']==part for a in c['actors']}
        planner.validate_actual_bindings(cohort,[b for b in prior_bindings if b['actor_id']in ids],partition=part)
    values={
        'component_ids':[c['component_id']for c in cohort['components']if c['partition']in prior_parts],
        'credential_root_ids':[a['original_credential_root_id']for c in cohort['components']if c['partition']in prior_parts for a in c['actors']],
        'actor_ids':[b['actor_id']for b in prior_bindings],
        'principals':[b['actual_principal']for b in prior_bindings],
        'LDAP_entry_UUIDs':[b['original_account_entry_uuid']for b in prior_bindings if b['original_account_entry_uuid']is not None],
        'native_SPKI_sha256':[b['native_public_key_sha256']for b in prior_bindings if b['native_public_key_sha256']is not None],
        'native_DER_sha256':[b['native_certificate_sha256']for b in prior_bindings if b['native_certificate_sha256']is not None],
        'owned_object_ids':[b['own_object_id']for b in prior_bindings if b['own_object_id']is not None]}
    need(all(len(v)==len(set(v))for v in values.values()),'actual_prior_material_roots_reused_across_parts')
    return {'prior_bindings_canonical_sha256':expected_digest,**{k:sorted(v)for k,v in values.items()}}


def _validate_request(value):
    _pinned_dev()
    need(type(value)is dict and set(value)==FIELDS and type(value['schema_version'])is int and value['schema_version']==4 and
         value['kind']==KIND and value['partition']in PARTS and type(value['component_count'])is int and value['component_count']==36,
         'closed_formal_only_36_component_request_required')
    for key in('plan_id',):dev.identifier(value[key])
    for key in('plan_canonical_sha256','native_CA_public_sha256','LDAP_config_raw_sha256'):dev.pin(value[key])
    need(type(value['source_boots'])is dict and set(value['source_boots'])=={'EVE','USERS','INTERNAL'},'three_actual_host_boots_required')
    for boot in value['source_boots'].values():dev.identifier(boot)
    exclusion=value['freshness_exclusion'];need(type(exclusion)is dict and set(exclusion)==EXCLUSION_FIELDS,'closed_actual_material_exclusion_required')
    dev.pin(exclusion['prior_bindings_canonical_sha256']);n=PARTS.index(value['partition'])
    expected={'component_ids':12+36*n,'credential_root_ids':34+99*n,'actor_ids':34+99*n,'principals':34+99*n,'LDAP_entry_UUIDs':22+63*n,
        'native_SPKI_sha256':12+36*n,'native_DER_sha256':12+36*n,'owned_object_ids':22+63*n}
    for key,count in expected.items():
        rows=exclusion[key]
        need(type(rows)is list and len(rows)==len(set(rows))==count,'complete_actual_prior_part_exclusion_required')
        if key in('component_ids','credential_root_ids','actor_ids','LDAP_entry_UUIDs'):
            for item in rows:dev.identifier(item)
        elif key in('native_SPKI_sha256','native_DER_sha256'):
            for item in rows:dev.pin(item)
        elif key=='principals':need(all(type(item)is str and dev.re.fullmatch('u[0-9a-f]{24}',item)for item in rows),'prior_opaque_principals_required')
        else:need(all(type(item)is int and 1000000<=item<900000000 for item in rows),'prior_owned_resources_required')
    actors=value['actors'];need(type(actors)is list and len(actors)==99,'formal_part_requires_63_HTTP_and_36_native_actors')
    seen={k:set()for k in('actor_id','credential_root_id','principal','own_object_id')};components={};channels=Counter()
    for actor in actors:
        need(type(actor)is dict and set(actor)==ACTOR_FIELDS,'closed_formal_actor_fields_required')
        for key in('actor_id','component_id','credential_root_id'):dev.identifier(actor[key])
        need(actor['channel']in('HTTP','native')and actor['approved_role']in('employee_like','QA_admin_like')and
             dev.re.fullmatch('u[0-9a-f]{24}',actor['principal'])is not None,'opaque_counterbalanced_formal_actor_required')
        for key in('actor_id','credential_root_id','principal'):
            need(actor[key]not in seen[key],'formal_material_reservation_reused');seen[key].add(actor[key])
        need(actor['actor_id']not in exclusion['actor_ids']and actor['principal']not in exclusion['principals']and
             actor['component_id']not in exclusion['component_ids']and actor['credential_root_id']not in exclusion['credential_root_ids'],
             'old_DEV_or_prior_formal_actor_reused')
        if actor['channel']=='HTTP':
            obj=actor['own_object_id'];need(type(obj)is int and 1000000<=obj<900000000 and obj not in seen['own_object_id']and
                obj not in exclusion['owned_object_ids'],'new_distinct_formal_owned_resource_required');seen['own_object_id'].add(obj)
        else:need(actor['own_object_id']is None,'native_has_no_HTTP_resource')
        channels[actor['channel']]+=1;components.setdefault(actor['component_id'],Counter())[actor['channel']]+=1
    need(len(components)==36 and channels=={'HTTP':63,'native':36}and
        all(c['native']==1 and c['HTTP']in(1,2)for c in components.values()),'exact_formal_36_root_topology_required')
    need(not seen['actor_id'].intersection(seen['credential_root_id'])and
         not set(components).intersection(seen['actor_id']|seen['credential_root_id']), 'formal_component_actor_or_credential_root_collision')
    role_by_component={}
    for actor in actors:
        previous=role_by_component.setdefault(actor['component_id'],actor['approved_role'])
        need(previous==actor['approved_role'],'one_counterbalanced_role_per_original_component_required')
    need(Counter(role_by_component.values())=={'employee_like':18,'QA_admin_like':18},'formal_part_counterbalanced_business_roles_required')
    return value


def validate_request(value):
    try:return _validate_request(value)
    except dev.ProvisionError:raise
    except(KeyError,TypeError,AttributeError,ValueError,OverflowError):
        raise dev.ProvisionError('invalid_nested_formal_material_request')from None


def _reserved_actor_rows(cohort,partition):
    return [{'actor_id':a['actor_id'],'component_id':c['component_id'],'credential_root_id':a['original_credential_root_id'],
        'principal':a['opaque_principal'],'channel':a['channel'],'approved_role':c['approved_role'],'own_object_id':a['own_object_id']}
        for c in cohort['components']if c['partition']==partition for a in c['actors']]


def request_from_plan(cohort,*,partition,expected_plan_canonical_sha256,source_boots,native_CA_public_sha256,
        LDAP_config_raw_sha256,prior_actual_bindings,expected_prior_bindings_canonical_sha256):
    """Pure request construction; no host operation, key or permission is made."""
    planner.validate_plan(cohort);need(partition in PARTS,'formal_partition_required')
    need(sha(canonical(cohort))==expected_plan_canonical_sha256,'reserved_complete_cohort_plan_changed')
    actors=_reserved_actor_rows(cohort,partition)
    return validate_request({'schema_version':4,'kind':KIND,'partition':partition,'plan_id':cohort['plan_id'],
        'plan_canonical_sha256':expected_plan_canonical_sha256,'component_count':36,'actors':actors,'source_boots':dict(source_boots),
        'native_CA_public_sha256':native_CA_public_sha256,'LDAP_config_raw_sha256':LDAP_config_raw_sha256,
        'freshness_exclusion':_exclusion(cohort,partition,prior_actual_bindings,expected_prior_bindings_canonical_sha256)})


def validate_actual_part_bindings(cohort,request,bindings,*,expected_bindings_canonical_sha256):
    """Public metadata only; authenticate original host receipts independently."""
    validate_request(request);planner.validate_plan(cohort)
    need(cohort['plan_id']==request['plan_id']and sha(canonical(cohort))==request['plan_canonical_sha256'],
         'reserved_complete_formal_plan_changed')
    need(request['actors']==_reserved_actor_rows(cohort,request['partition']),
         'formal_request_actor_ownership_differs_from_reserved_plan')
    need(sha(canonical(bindings))==expected_bindings_canonical_sha256,'actual_formal_binding_inventory_changed')
    result=planner.validate_actual_bindings(cohort,bindings,partition=request['partition'])
    exclusion=request['freshness_exclusion']
    for field,old in(('original_account_entry_uuid','LDAP_entry_UUIDs'),('native_public_key_sha256','native_SPKI_sha256'),
                     ('native_certificate_sha256','native_DER_sha256')):
        values={b[field]for b in bindings if b[field]is not None}
        need(not values.intersection(exclusion[old]),'actual_formal_account_or_key_root_reused_from_prior_part')
    return {**result,'partition':request['partition'],'formal_materials_only_not_source_GT_or_independence':True}


def actor_root(request,actor):
    return BASE/request['plan_id']/request['partition']/actor['actor_id']


class PrivateFormalPasswordBatch(dev.PrivatePasswordBatch):
    def __init__(self,request,rows):super().__init__(rows);self._plan=request['plan_id'];self._part=request['partition']
    def encode_for_authenticated_management_stdin(self):
        return dev.canonical({'kind':'private_formal_password_stdin_v4','plan_id':self._plan,'partition':self._part,'credentials':self._rows})


def holder_private_password_batch(request):
    validate_request(request);dev.host_guard('USERS',request['source_boots']['USERS']);rows=[]
    for actor in request['actors']:
        if actor['channel']!='HTTP':continue
        path=dev.protected(actor_root(request,actor)/'credentials.json',owner=1000,private=True,maximum=8192)
        value=dev.json.loads(path.read_bytes())
        need(set(value)=={'username','password'}and value['username']==actor['principal']and
            type(value['password'])is str and 32<=len(value['password'])<=256,'exact_formal_holder_credential_required')
        rows.append({'actor_id':actor['actor_id'],'principal':actor['principal'],'password':value['password']})
    need(len(rows)==len({r['password']for r in rows})==63,'complete_distinct_formal_passwords_required')
    return PrivateFormalPasswordBatch(request,rows)


def private_delta(request,private_wire):
    validate_request(request);value=dev.json.loads(private_wire)
    need(set(value)=={'kind','plan_id','partition','credentials'}and value['kind']=='private_formal_password_stdin_v4'and
         value['plan_id']==request['plan_id']and value['partition']==request['partition'],'same_formal_part_private_RAM_stdin_required')
    actors={a['actor_id']:a for a in request['actors']if a['channel']=='HTTP'}
    need(type(value['credentials'])is list and len(value['credentials'])==len(actors)==63,'complete_formal_private_credentials_required')
    passwords={};blocks=[]
    for row in value['credentials']:
        need(set(row)=={'actor_id','principal','password'}and row['actor_id']in actors and row['actor_id']not in passwords,'unique_formal_private_actor_required')
        actor=actors[row['actor_id']];password=row['password']
        need(row['principal']==actor['principal']and type(password)is str and 32<=len(password)<=256 and '\x00'not in password,'exact_private_formal_credential_required')
        passwords[row['actor_id']]=password;salt=dev.secrets.token_bytes(16)
        hashed='{SSHA}'+dev.base64.b64encode(hashlib.sha1(password.encode()+salt).digest()+salt).decode()
        principal=actor['principal'];blocks.append('dn: uid='+principal+',ou=people,'+dev.SUFFIX+'\nobjectClass: inetOrgPerson\ncn: '+principal+
            '\nsn: Research\nuid: '+principal+'\ndescription: controlled '+actor['approved_role']+' actor\nuserPassword: '+hashed+'\n')
    need(len(set(passwords.values()))==63,'distinct_actual_formal_passwords_required')
    return ('\n'.join(blocks)+'\n').encode(),passwords


def _primitive_ast_sha(node):
    # Python 3.12 added an empty type_params field to unchanged non-generic
    # functions. Normalize only that absent/empty representation difference;
    # the complete original file remains byte-pinned before AST extraction.
    node=copy.deepcopy(node)
    for item in ast.walk(node):
        if getattr(item,'type_params',None)==[]:delattr(item,'type_params')
    return sha(ast.dump(node,include_attributes=False).encode())


def primitive_sources():
    """Pinned AST extraction with ONLY the enumerated count/path changes."""
    raw=_pinned_dev();tree=ast.parse(raw);result={}
    for name,expected in PRIMITIVE_AST_SHA.items():
        node=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name==name)
        need(_primitive_ast_sha(node)==expected,'frozen_DEV_function_AST_changed:'+name)
        original=ast.get_source_segment(raw,node);source=original
        for old,new,count in PRIMITIVE_REWRITES[name]:
            need(source.count(old)==count and new not in source,'closed_formal_literal_rewrite_changed:'+name)
            source=source.replace(old,new)
        inverse=source
        for old,new,count in reversed(PRIMITIVE_REWRITES[name]):
            need(inverse.count(new)==count,'formal_literal_rewrite_inventory_changed:'+name)
            inverse=inverse.replace(new,old)
        need(inverse==original,'unreviewed_formal_primitive_delta:'+name)
        ast.parse(source);result[name]=source+'\n'
    return result


def _backend(request):
    """Compile only the pinned bodies in a private namespace, never DEV globals."""
    validate_request(request);namespace=dict(vars(dev))
    namespace.update(validate_request=validate_request,actor_root=lambda actor:actor_root(request,actor),private_delta=private_delta)
    for name,source in primitive_sources().items():
        exec(compile(source,'pinned_formal_'+name,'exec'),namespace)
    return {key:namespace[name]for key,name in(('holder','holder_prepare'),('directory','internal_apply_directory_and_resources'),
        ('signer','eve_sign_native_CSRs'),('installer','holder_install_native_certificates'))}


def _tag(request,value,status):
    result=copy.deepcopy(value);result.update(kind='formal_partition_material_result_v4',partition=request['partition'],
        plan_id=request['plan_id'],frozen_DEV_primitives_sha256=DEV_SHA,formal_component_count=36,model_or_source_or_GT_created=False)
    if value['status']!='HOLD':result['status']=status
    return result


def holder_prepare(request):
    operations=_backend(request);dev.host_guard('USERS',request['source_boots']['USERS'])
    account=dev.pwd.getpwnam('lab02');need((account.pw_uid,account.pw_gid)==(1000,1000),'actual_holder_UID_GID_required')
    for directory in(BASE,BASE/request['plan_id']):
        if not directory.exists():
            dev.protected(directory.parent,owner=1000,directory=True);directory.mkdir(mode=0o700);dev.os.chown(directory,1000,1000);dev.sync(directory.parent)
        dev.protected(directory,owner=1000,directory=True)
    part=BASE/request['plan_id']/request['partition'];need(not part.exists()and not part.is_symlink(),'fresh_formal_part_holder_namespace_required')
    part.mkdir(mode=0o700);dev.os.chown(part,1000,1000);dev.sync(part.parent)
    return _tag(request,operations['holder'](request),'formal99_holder_materials_created_no_source_events')


def internal_apply_directory_and_resources(request,private_wire):
    value=_backend(request)['directory'](request,private_wire)
    if value['status']!='HOLD':
        rows=value['accounts'];excluded=request['freshness_exclusion']['LDAP_entry_UUIDs']
        need(len(rows)==63 and len({r['entry_uuid']for r in rows})==63 and
             not {r['entry_uuid']for r in rows}.intersection(excluded),'formal_actual_LDAP_entry_UUID_reused')
    return _tag(request,value,'formal63_LDAP_accounts_and_owned_items_created')


def _fresh_native(request,rows):
    exclusion=request['freshness_exclusion']
    for field,previous in(('public_key_sha256','native_SPKI_sha256'),('certificate_DER_sha256','native_DER_sha256')):
        values=[r[field]for r in rows]
        need(len(values)==len(set(values))==36 and not set(values).intersection(exclusion[previous]),'formal_actual_native_key_or_certificate_reused')


def eve_sign_native_CSRs(request,holder_public,*,CA_certificate,CA_private_key):
    operations=_backend(request);dev.host_guard('EVE',request['source_boots']['EVE'])
    need(holder_public.get('partition')==request['partition']and holder_public.get('plan_id')==request['plan_id'],
         'same_formal_part_holder_publication_required')
    native={a['actor_id']:a for a in request['actors']if a['channel']=='native'}
    rows=[r for r in holder_public['actors']if r['channel']=='native'];keys=set();seen=set()
    need(len(rows)==36,'complete_formal_CSR_roster_required')
    for row in rows:
        actor=native.get(row['actor_id']);need(actor is not None and actor['actor_id']not in seen and
            row['principal']==actor['principal'],'exact_formal_CSR_actor_required');seen.add(actor['actor_id'])
        csr=dev.base64.b64decode(row['CSR_base64'],validate=True)
        need(0<len(csr)<=16384 and sha(csr)==row['CSR_raw_sha256'],'formal_public_CSR_pin_changed')
        public=dev.command(['/usr/bin/openssl','req','-pubkey','-noout'],data=csr,limit=16384)
        spki=sha(dev.command(['/usr/bin/openssl','pkey','-pubin','-outform','DER'],data=public,limit=16384))
        need(spki not in keys and spki not in request['freshness_exclusion']['native_SPKI_sha256'],
             'old_or_repeated_formal_native_CSR_key_refused_before_signing');keys.add(spki)
    value=operations['signer'](request,holder_public,CA_certificate=CA_certificate,CA_private_key=CA_private_key)
    _fresh_native(request,value['actors'])
    return _tag(request,value,'formal36_native_certificates_signed_existing_CA')


def holder_install_native_certificates(request,publication):
    need(publication.get('partition')==request['partition']and publication.get('plan_id')==request['plan_id'],'same_formal_part_publication_required')
    _fresh_native(request,publication['actors'])
    return _tag(request,_backend(request)['installer'](request,publication),'formal36_native_holder_certificates_verified')
