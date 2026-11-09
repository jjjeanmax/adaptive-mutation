"""Native K original positive-proof prefixes and protected K quality.
Unsigned recipe only; no J profile/capability aliases and no source action on import.
"""
from __future__ import annotations
import hashlib,importlib.util,pathlib,sys
HERE=pathlib.Path(__file__).resolve().parent
PUBLIC_OPERATOR=HERE
sys.path.insert(0,str(PUBLIC_OPERATOR))
QUALITY_PATH=HERE/'source_opportunity_quality_v4k.py';QUALITY_SHA='0552b3611260229b8f4ae9d561cd3f0e744a1d2492bfe79b2a871f33e8018411'
RUNTIME_PATH=HERE.parent/'corporate-services-v4/entity_runtime_v4k.py';RUNTIME_SHA='feae12568d3c1ed6b055d1a081cd52c740b5be9f9afaa350c80f5a6efee2b801'
ORIGINAL_PATH=PUBLIC_OPERATOR/'development_prefix_replay_v4j.py';PARENT_SHA='d65f52f32ba6077fb0084ba3032d6bcffc7215e65ce660a6279884e5839d2af7'
MODULE_SHA=hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()

def _module(path,pin,name):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=pin:raise ValueError('exact_K_quality_or_projection_module_required')
    if name not in sys.modules:
        s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m)
    m=sys.modules[name]
    if pathlib.Path(m.__file__).resolve()!=path:raise ValueError('K_prefix_dependency_import_shadowed')
    return m

def _load_quality():return _module(QUALITY_PATH,QUALITY_SHA,'source_opportunity_quality_v4k')
def _load_runtime():return _module(RUNTIME_PATH,RUNTIME_SHA,'entity_runtime_v4k')
def quality_module():return _load_quality()
def runtime_module():return _load_runtime()

def _changed(text,changes):
    out=text
    for old,new,count in changes:
        if out.count(old)!=count:raise ValueError('closed_native_K_prefix_delta_mismatch:'+old[:70])
        out=out.replace(old,new)
    back=out
    for old,new,_ in reversed(changes):back=back.replace(new,old)
    if back!=text:raise ValueError('only_K_outer_quality_actual_count_namespace_may_change')
    return out

if hashlib.sha256(ORIGINAL_PATH.read_bytes()).hexdigest()!=PARENT_SHA:raise ValueError('frozen_original_J_prefix_constructor_required')
_source=ORIGINAL_PATH.read_text(encoding='utf-8')
_source=_changed(_source,[
 ('import source_opportunity_quality_v4j as quality_tools','quality_tools = _load_quality()',1),
 ('path = HERE / "development_prefix_replay_v4i.py"','path = PUBLIC_OPERATOR / "development_prefix_replay_v4i.py"',1),
 ('V4j','V4k',3),('J_','K_',20),
 ('runtime = importlib.import_module("entity_runtime_v4j")','runtime = _load_runtime()',1),
 ('def build_prefix_reservation(directory, *, verification_pins, expected_outer_module_sha256, tick_count=None):','def build_prefix_reservation(directory, *, verification_pins, expected_outer_module_path, expected_outer_module_sha256, tick_count=None):',1),
 ('expected_outer_module_sha256=expected_outer_module_sha256)','expected_outer_module_path=expected_outer_module_path, expected_outer_module_sha256=expected_outer_module_sha256)',1),
])
exec(compile(_source,'<K_genuine_outer_and_same_I_prefix_arithmetic_with_actual_N>','exec'),globals())
