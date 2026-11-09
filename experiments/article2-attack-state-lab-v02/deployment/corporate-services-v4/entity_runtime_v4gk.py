"""Explicit API-G/native-K source-quality composition before V4 memory.

Private prototype. Both capabilities retain their actual new factories; a K
token is never relabelled as J, and JSON is never source authority. Numerical
V4 classifier/memory kernels and TRAIN support minima remain unchanged.
"""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import entity_runtime_v4g as G

PARENT_G_SHA='6e11bbf9831268f472206d10103bfa5feb497063687ec80633817cbd57b61e1e'
K_PREFIX_SHA='e31db3f8d1c871fc86a88e8420ec8e9168dc4358d2d9b399cfcefecf1a971791'
K_QUALITY_SHA='0552b3611260229b8f4ae9d561cd3f0e744a1d2492bfe79b2a871f33e8018411'
K_AMENDMENT_SHA='23c8d48dfebe5cb46577c37fa51dfe55650e70312ec2a32db0b9dc1b0bed315f'

def _pin(path,digest):
    if hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError('exact_G_K_observation_composition_source_required')

def quality_module():
    import development_prefix_replay_v4k as module
    path=G.PUBLIC/'eve-ng-operator/development_prefix_replay_v4k.py';_pin(path,K_PREFIX_SHA)
    if Path(module.__file__).resolve()!=path:raise ValueError('K_prefix_module_shadowed')
    quality=module.quality_module();qpath=G.PUBLIC/'eve-ng-operator/source_opportunity_quality_v4k.py'
    _pin(qpath,K_QUALITY_SHA)
    if Path(quality.__file__).resolve()!=qpath:raise ValueError('K_quality_module_shadowed')
    return quality

def amendment():
    path=G.PUBLIC.parent/'config/source_quality_amendment_v4k.json';_pin(path,K_AMENDMENT_SHA)
    return {'kind':'prospective_API_G_native_K_observation_quality_composition_v1',
        'API_G_contract_sha256':G.CONTRACT_SHA,'native_K_amendment':json.loads(path.read_bytes()),
        'native_K_quality_sha256':K_QUALITY_SHA,'native_K_prefix_sha256':K_PREFIX_SHA,
        'API_and_native_gaps_reset_only_matching_entity_source_before_fusion':True,
        'TRAIN_only_features_numeric_kernels_and_support_minima_unchanged':True,
        'old_J_token_alias_or_JSON_authority':False,'formal_capture_authorized':False}

def _build():
    _pin(Path(G.__file__),PARENT_G_SHA)
    source=Path(G.__file__).read_text(encoding='utf-8')
    node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)and n.name=='_build')
    body=ast.get_source_segment(source,node)
    old='native_quality_tools.VerifiedSourceOpportunityQualityV4j'
    if body.count(old)!=2:raise ValueError('exact_explicit_native_quality_type_boundary_required')
    body=body.replace(old,'native_quality_tools.VerifiedSourceOpportunityQualityV4k')
    line="    exec(compile(source, '<same_V4_kernels_with_declared_API_G_and_native_J_quality>', 'exec'), scope)"
    if body.count(line)!=1:raise ValueError('exact_G_K_class_namespace_boundary_required')
    body=body.replace(line,"    source = source.replace('ProjectedEntityReplayV4g', 'ProjectedEntityReplayV4gk').replace('v4g', 'v4gk')\n"+line)
    scope={**G.__dict__,'__name__':__name__,'__file__':__file__,'_source':G._source,
        '_quality':G._quality,'_breaks':G._breaks,'amendment':amendment,
        'native_quality_tools':quality_module()}
    exec(compile(body,'<explicit_API_G_native_K_quality_same_V4_composition>', 'exec'),scope)
    return scope['_build']()

_ENGINE=_build()
ProjectedEntityReplayV4gk=_ENGINE['ProjectedEntityReplayV4gk']
project=_ENGINE['project']
variant_sha256=_ENGINE['variant_sha256']
training_selection=_ENGINE['training_selection']
training_memory_streams=_ENGINE['training_memory_streams']
score=_ENGINE['score']
predict=_ENGINE['predict']
original_memory=_ENGINE['original_memory']
original=_ENGINE['original']
reference=_ENGINE['reference']
need,sha=_ENGINE['need'],_ENGINE['sha']
MODULE_SHA=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
