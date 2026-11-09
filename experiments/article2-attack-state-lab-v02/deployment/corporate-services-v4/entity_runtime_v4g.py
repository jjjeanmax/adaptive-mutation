"""Prospective API-G + native-J quality before unchanged V4 numerical kernels.

Only genuine typed source qualities are accepted. API gaps reset the matching
API entity, native-J gaps retain their original source-local semantics. This
additive observation policy changes selection/segmentation and calibration
lineage, not TRAIN references, evidence rules, optimizer or support minima.
"""
from __future__ import annotations
import ast
import hashlib
from pathlib import Path
import sys

_HERE = Path(__file__).resolve().parent
PUBLIC = (_HERE.parent if _HERE.name == 'corporate-services-v4' else
          _HERE.parent/'adaptive-mutation/experiments/article2-attack-state-lab-v02/deployment')
sys.path[:0] = [str(PUBLIC/'corporate-services-v4'), str(PUBLIC/'corporate-services-v3'), str(PUBLIC/'eve-ng-operator')]
import entity_runtime_v4j as parent
import api_source_opportunity_quality_v4g as API_quality_tools
import source_opportunity_quality_v4j as native_quality_tools

PARENT_J_SHA = 'c4bce10c9ca701875b21afd1a4c8348c7b6aa0d29704c046270c32e9d3576dd5'
CONTRACT_SHA = '934a79a00fcf701de228f9c262845fbfaee5fdd7ed052b4f36c99b47ab34e877'

def _source():
    path = Path(parent.__file__).resolve()
    if path != PUBLIC/'corporate-services-v4/entity_runtime_v4j.py' or hashlib.sha256(path.read_bytes()).hexdigest() != PARENT_J_SHA:
        raise ValueError('exact_unchanged_J_pre_memory_runtime_required')
    return path.read_text(encoding='utf-8')

def _quality(identity, instant, qualities):
    family = identity['source_family']
    if family not in ('api', 'native_delegated'):
        raise ValueError('explicit_supported_source_family_required')
    matched = [value for value in qualities if value.matches(identity)]
    if len(matched) != 1: raise ValueError('one_genuine_quality_for_matching_API_G_or_native_J_epoch_required')
    return matched[0].assess(identity, instant)

def _breaks(identity, start, end, qualities):
    if start is None: return []
    matched = [value for value in qualities if value.matches(identity)]
    if len(matched) != 1: raise ValueError('one_genuine_quality_for_matching_API_G_or_native_J_epoch_required')
    return matched[0].breaks_between(identity, start, end)

def _deduplicate_qualities(values):
    # One collection capability may legitimately accompany both the API and
    # native projections of a joint case. Repeating that exact protected
    # record adds no second source. Distinct records remain separate and the
    # per-epoch one-match guard still rejects conflicting source authorities.
    unique={}
    for value in values:
        key=(type(value),parent.reference.canonical(value.record()))
        unique.setdefault(key,value)
    return tuple(unique.values())

def amendment():
    return {'kind': 'prospective_API_G_plus_native_J_observation_quality_amendment_v1',
        'API_G_contract_sha256': CONTRACT_SHA,
        'unchanged_native_J_amendment': parent.amendment(),
        'API_and_native_gaps_reset_only_matching_entity_source_before_fusion': True,
        'quality_break_is_new_observation_policy_not_unchanged_old_V4_semantics': True,
        'TRAIN_only_references_features_numeric_kernels_and_support_minima_unchanged': True,
        'no_synthetic_empty_tick_feature_or_q0': True,
        'formal_capture_authorized': False}

def _build():
    source = _source()
    # Closed source composition retains the independently reviewed complete
    # TRAIN joins, segmentation and original decision/effect composition.
    # Only source-family dispatch, exact quality types and variant namespace
    # change; old module globals and historical artifacts remain untouched.
    tree = ast.parse(source)
    segments = {name: ast.get_source_segment(source, next(n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name == name))
        for name in ('_quality', '_breaks', 'amendment')}
    for name, segment in segments.items():
        if source.count(segment) != 1: raise ValueError('one_closed_parent_runtime_boundary_required')
        source = source.replace(segment, '# API-G replacement supplied in isolated globals: '+name)
    old = 'all(type(q) is quality_tools.VerifiedSourceOpportunityQualityV4j for q in qualities)'
    new = 'all(type(q) in (API_quality_tools.VerifiedAPISourceOpportunityQualityV4g, native_quality_tools.VerifiedSourceOpportunityQualityV4j) for q in qualities)'
    if source.count(old) != 1: raise ValueError('exact_parent_typed_quality_boundary_required')
    source = source.replace(old, new)
    old = 'qualities = tuple(q for p in projected for q in p.qualities())'
    if source.count(old) != 1: raise ValueError('one_TRAIN_quality_aggregation_boundary_required')
    source = source.replace(old,'qualities = _deduplicate_qualities(q for p in projected for q in p.qualities())')
    source = source.replace('V4j', 'V4g').replace('v4j', 'v4g')
    # Renaming the policy namespace must not rename the frozen import target.
    source = source.replace('import source_opportunity_quality_v4g as quality_tools',
                            'import source_opportunity_quality_v4j as quality_tools')
    source = source.replace('native_quality_tools.VerifiedSourceOpportunityQualityV4g',
                            'native_quality_tools.VerifiedSourceOpportunityQualityV4j')
    source = source.replace('J_source_quality', 'source_opportunity_quality')
    source = source.replace('J_memory_break_events', 'source_memory_break_events')
    source = source.replace('_J_quality', '_source_quality').replace('_J_breaks', '_source_breaks')
    source = source.replace('J_quality_policy_variant', 'API_G_native_J_quality_policy_variant')
    source = source.replace('J_quality_amendment_sha256', 'API_G_native_J_quality_amendment_sha256')
    source = source.replace('"J_asof_TRAIN_quality_selection_v1"', '"API_G_native_J_asof_TRAIN_quality_selection_v1"')
    scope = {'__name__': __name__+'_closed_parent', '__file__': __file__,
        '_quality': _quality, '_breaks': _breaks, '_deduplicate_qualities': _deduplicate_qualities, 'amendment': amendment,
        'API_quality_tools': API_quality_tools, 'native_quality_tools': native_quality_tools}
    exec(compile(source, '<same_V4_kernels_with_declared_API_G_and_native_J_quality>', 'exec'), scope)
    # The imported old J quality provider is never an API authority.
    return scope

_ENGINE = _build()
ProjectedEntityReplayV4g = _ENGINE['ProjectedEntityReplayV4g']
project = _ENGINE['project']
variant_sha256 = _ENGINE['variant_sha256']
training_selection = _ENGINE['training_selection']
training_memory_streams = _ENGINE['training_memory_streams']
score = _ENGINE['score']
predict = _ENGINE['predict']
original_memory = _ENGINE['original_memory']
original = _ENGINE['original']
reference = _ENGINE['reference']
need, sha = _ENGINE['need'], _ENGINE['sha']
MODULE_SHA = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
