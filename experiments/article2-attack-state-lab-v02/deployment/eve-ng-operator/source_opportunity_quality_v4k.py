"""Prospective native K opportunity quality; new token after genuine K admission.
Source-only metadata; no actor/GT/model authority or source operation on import.
The frozen J causal opportunity arithmetic is reused in an isolated namespace.
"""
from __future__ import annotations
import ast,hashlib,importlib,importlib.util,json,math,pathlib,re,sys
HERE=pathlib.Path(__file__).resolve().parent
PUBLIC=HERE
if str(PUBLIC)not in sys.path:sys.path.insert(0,str(PUBLIC))
import source_opportunity_quality_v4j as original
import development_prefix_replay_v4i as prefix_parent
ORIGINAL_SHA='b13dfb2794e5e207dfb92fc20834670cadad150fff75893ca3f7f777440d4a79'
PREFIX_SHA='704dc7567e2f759bfb23f38f29c976aae75ac388a667796f89dbe1b84a3dc9fd'
PROVIDER_SHA='68aa3176787eac78cd5cdc9c19da00e6c8a8aefee96a9dc4456ce59f34488286'
MODULE_SHA=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest();_TOKEN=object()
Path=pathlib.Path;need,canonical,epoch,_read=original.need,original.canonical,original.epoch,original._read

def _source():
    p=PUBLIC/'source_opportunity_quality_v4j.py';need(Path(original.__file__).resolve()==p and hashlib.sha256(p.read_bytes()).hexdigest()==ORIGINAL_SHA,'frozen_J_opportunity_arithmetic_required');return p.read_text(encoding='utf-8')

def _load_outer(path,pin):
    p=Path(path).resolve(strict=True);need(p==(PUBLIC/'native_development_collection_v4k.py').resolve()and type(pin)is str and re.fullmatch('[a-f0-9]{64}',pin)is not None,'explicit_reserved_K_outer_location_and_pin_required')
    for q in(p,*p.parents):need(not q.is_symlink()and not(getattr(q.lstat(),'st_file_attributes',0)&1024),'K_outer_reparse_forbidden')
    need(p.is_file()and p.stat().st_size<=1048576 and hashlib.sha256(p.read_bytes()).hexdigest()==pin,'exact_K_outer_source_bytes_required');m=importlib.import_module('native_development_collection_v4k')
    need(Path(m.__file__).resolve()==p and callable(getattr(m,'verify_native_development_collection_v4k',None)),'genuine_K_public_verifier_required');return m,p

def _check_batch(batch):
    p=PUBLIC/'development_prefix_replay_v4i.py';need(Path(prefix_parent.__file__).resolve()==p and hashlib.sha256(p.read_bytes()).hexdigest()==PREFIX_SHA,'unchanged_original_prefix_provider_loader_required');provider=prefix_parent.replay._native();need(hashlib.sha256(Path(provider.__file__).read_bytes()).hexdigest()==PROVIDER_SHA and type(batch)is provider.VerifiedNativeV3Series,'unchanged_genuine_V3_native_series_not_JSON_or_J_quality_required');batch.authorized_record()

def _replace(source,changes):
    current=source
    for old,new,count in changes:need(current.count(old)==count,'closed_K_quality_delta_mismatch:'+old[:70]);current=current.replace(old,new)
    inverse=current
    for old,new,_ in reversed(changes):inverse=inverse.replace(new,old)
    need(inverse==source,'only_declared_K_quality_namespace_and_outer_boundary_changes_allowed');return current

_source_text=_source();_tree=ast.parse(_source_text)
_class_node=next(n for n in _tree.body if isinstance(n,ast.ClassDef)and n.name=='VerifiedSourceOpportunityQualityV4j')
_class=ast.get_source_segment(_source_text,_class_node)
_class=_replace(_class,[('A full original J collection and its sealed observation-quality facts.','A full admitted K collection and its sealed observation-quality facts.',1),('class VerifiedSourceOpportunityQualityV4j:','class VerifiedSourceOpportunityQualityV4k:',1),('J_source_opportunity_unobserved_as_of_decision','K_source_opportunity_unobserved_as_of_decision',1),('sealed J source quality is immutable','sealed K source quality is immutable',1),('actual_J_outer_verification_factory_required','actual_K_outer_verification_factory_required',1)])
exec(compile(_class,'<fresh_K_quality_token_same_frozen_J_assessment>','exec'),globals())
_factory_node=next(n for n in _tree.body if isinstance(n,ast.FunctionDef)and n.name=='verify_source_quality')
_factory=ast.get_source_segment(_source_text,_factory_node)
_loader='''    outer = importlib.import_module("native_development_collection_v4j")
    path = HERE / "native_development_collection_v4j.py"
    need(Path(outer.__file__).resolve() == path
         and hashlib.sha256(path.read_bytes()).hexdigest() == expected_outer_module_sha256,
         "externally_reserved_exact_J_outer_verifier_required")
    batch = outer.verify_native_development_collection_v4j(directory, **verification_pins)
    batch.authorized_record()'''
_replacement='''    outer, path = _load_outer(expected_outer_module_path, expected_outer_module_sha256)
    batch = outer.verify_native_development_collection_v4k(directory, **verification_pins)
    _check_batch(batch)'''
_factory=_replace(_factory,[('Run full J verifier once; partial terminal horizons cannot enter here.','Run the genuine K verifier once; partial terminal horizons cannot enter here.',1),('def verify_source_quality(directory, *, verification_pins, expected_outer_module_sha256):','def verify_source_quality(directory, *, verification_pins, expected_outer_module_path, expected_outer_module_sha256):',1),(_loader,_replacement,1),('"J_causal_opportunity_quality_v1"','"K_same_J_causal_opportunity_quality_declared_D_TCB_v1"',1),('"verified_native_J_opportunity_quality_v1"','"verified_native_K_opportunity_quality_v1"',1),('return VerifiedSourceOpportunityQualityV4j(record, batch, _authority=_TOKEN)','record["parent_J_quality_module_sha256"] = ORIGINAL_SHA\n    record["genuine_native_provider_sha256"] = PROVIDER_SHA\n    record["outer_module_basename"] = path.name\n    record["new_K_acquisition_TCB_not_J_profile_alias"] = True\n    return VerifiedSourceOpportunityQualityV4k(record, batch, _authority=_TOKEN)',1)])
exec(compile(_factory,'<genuine_K_outer_then_same_J_opportunity_arithmetic>','exec'),globals())
