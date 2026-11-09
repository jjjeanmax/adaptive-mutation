"""Native-only K projection/quality before unchanged numerical V4 controls.
Mixed/API source replay is refused; it requires a separate typed G+K consumer.
"""
from __future__ import annotations
import hashlib,importlib.util,pathlib,sys
HERE=pathlib.Path(__file__).resolve().parent
PUBLIC_OPERATOR=HERE.parent/'eve-ng-operator'
PUBLIC_SERVICE=HERE
sys.path[:0]=[str(PUBLIC_OPERATOR),str(PUBLIC_SERVICE)]
QUALITY_PATH=PUBLIC_OPERATOR/'source_opportunity_quality_v4k.py'
QUALITY_SHA='0552b3611260229b8f4ae9d561cd3f0e744a1d2492bfe79b2a871f33e8018411'
ORIGINAL_PATH=PUBLIC_SERVICE/'entity_runtime_v4j.py'
ORIGINAL_SHA='c4bce10c9ca701875b21afd1a4c8348c7b6aa0d29704c046270c32e9d3576dd5'
AMENDMENT_SHA='23c8d48dfebe5cb46577c37fa51dfe55650e70312ec2a32db0b9dc1b0bed315f'

def _load_quality():
    if hashlib.sha256(QUALITY_PATH.read_bytes()).hexdigest()!=QUALITY_SHA:raise ValueError('exact_native_K_quality_module_required')
    name='source_opportunity_quality_v4k'
    if name not in sys.modules:
        s=importlib.util.spec_from_file_location(name,QUALITY_PATH);m=importlib.util.module_from_spec(s);sys.modules[name]=m;s.loader.exec_module(m)
    m=sys.modules[name]
    if pathlib.Path(m.__file__).resolve()!=QUALITY_PATH:raise ValueError('K_quality_module_shadowed')
    return m

def _changed(text,changes):
    out=text
    for old,new,count in changes:
        if out.count(old)!=count:raise ValueError('closed_native_K_runtime_delta_mismatch:'+old[:60])
        out=out.replace(old,new)
    back=out
    for old,new,_ in reversed(changes):back=back.replace(new,old)
    if back!=text:raise ValueError('only_declared_native_K_runtime_names_and_quality_loader_changes_allowed')
    return out

if hashlib.sha256(ORIGINAL_PATH.read_bytes()).hexdigest()!=ORIGINAL_SHA:raise ValueError('frozen_J_numeric_composition_required')
_source=ORIGINAL_PATH.read_text(encoding='utf-8')
_source=_changed(_source,[
 ('OPERATOR = HERE.parent / "eve-ng-operator"','OPERATOR = PUBLIC_OPERATOR',1),
 ('import source_opportunity_quality_v4j as quality_tools','quality_tools = _load_quality()',1),
 ('AMENDMENT = HERE.parents[1] / "config/source_quality_amendment_v4j.json"','AMENDMENT = HERE.parents[1] / "config/source_quality_amendment_v4k.json"',1),
 ('V4j','V4k',8),('J_','K_',28),
 ('source_causal_entity_replay_projection_v4j','source_causal_entity_replay_projection_v4k',1),
 ('prospective_K_observation_quality_amendment_v1','prospective_K_native_observation_quality_amendment_v1',1),
 ('    value = json.loads(AMENDMENT.read_bytes())','    need(hashlib.sha256(AMENDMENT.read_bytes()).hexdigest() == AMENDMENT_SHA, "exact_native_K_observation_amendment_required")\n    value = json.loads(AMENDMENT.read_bytes())',1),
])
exec(compile(_source,'<native_K_same_J_quality_before_original_V4_controls>','exec'),globals())
_native_project=project

def project(replay,*,source_qualities,API_full_source_pairs=()):
    parent=replay.authorized_record()['logical_result'];sources=parent['reservation']['sources']
    need(sources and all(s['family']=='native_delegated'for s in sources)and not API_full_source_pairs,
         'K_native_only_projection_API_or_mixed_requires_explicit_combined_G_K_runtime')
    return _native_project(replay,source_qualities=source_qualities,API_full_source_pairs=())
