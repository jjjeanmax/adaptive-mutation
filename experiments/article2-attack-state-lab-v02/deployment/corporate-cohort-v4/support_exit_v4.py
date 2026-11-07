"""Counts of actual nonempty V4 observations and reviewed phases; never fitting.

Actual component union, oracle authority and public-context provenance remain
external reviewed inputs. Repeated holding episodes are collapsed to that same
component root. DEVELOPMENT counts cannot authorize TRAIN or reduce its minima.
TEST labels are deliberately outside this pre-fit support-audit interface.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys

import phase_entry_normalization_v4 as oracle

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]
SERVICES=HERE.parent/'corporate-services-v4'
sys.path[:0]=[str(SERVICES),str(LAB)]
import train_normal_reference_v4 as reference
import label_memory_r08a as kernels

METHOD_SHA='a9c1265caa08228b32f44a4ff50c01b367bf33ef9b8f39a3938041c8c407a57b'
PARENT_SHA='b2b1fb2dde0dfbeb60240bdb139ee471afd9ef2788293ca7e91d2a27550ce29c'
PARTS={'development','train','calibration','policy'}


def canonical(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def sha(v):return hashlib.sha256(canonical(v)).hexdigest()
def need(v,r):
    if not v:raise ValueError(r)


def _policy():
    def pinned(name,digest):
        raw=(LAB/'config'/name).read_bytes().replace(b'\r\n',b'\n')
        need(hashlib.sha256(raw).hexdigest()==digest,'unchanged_support_minima_required')
        return json.loads(raw)
    return pinned('entity_method_v4.json',METHOD_SHA),pinned('enterprise_research_r08b.json',PARENT_SHA)


def _observation_rows(observations):
    need(Path(reference.__file__).resolve()==SERVICES/'train_normal_reference_v4.py','original_reference_observation_provider_required')
    seen,windows,events=set(),set(),set();rows=[]
    for observation in observations:
        need(type(observation)is reference.ReferenceObservationV4,'sealed_nonempty_reference_observation_required')
        row=observation.record()
        need(row['window_seconds']==2. and row['numeric_features']['event_count']>0,'unchanged_nonempty_two_second_feature_window_required')
        need(row['feature_id']not in seen and row['support_window_id']not in windows,'original_nonempty_feature_window_repeated')
        need(not events.intersection(row['original_observation_tokens']),'original_source_event_replayed_as_new_support')
        seen.add(row['feature_id']);windows.add(row['support_window_id']);events.update(row['original_observation_tokens']);rows.append(row)
    return rows


def annotations_at_original_ticks(observations,*,normalized_raw,expected_normalized_sha256,
        component_by_feature,public_context_by_feature,partition):
    """Apply existing exact-scope oracle rules at original scheduled decisions.

    The supplied raw normalization pin must be independently reviewed by root;
    this function cannot authenticate or approve it. Empty ticks never enter
    this positive-feature inventory and must remain separately reported.
    """
    need(partition in PARTS,'TEST_or_unknown_partition_not_opened_by_support_audit')
    need(type(normalized_raw)is bytes and hashlib.sha256(normalized_raw).hexdigest()==expected_normalized_sha256,
         'externally_pinned_reviewed_oracle_bytes_required')
    value=json.loads(normalized_raw)
    need(value['kind']=='offline_reviewed_attained_phase_entries_v4' and value['policy_id']==oracle.POLICY_ID,
         'existing_reviewed_phase_normalization_required')
    groups={canonical(g['entity']):g for g in value['entities']}
    need(len(groups)==len(value['entities']),'duplicate_exact_oracle_entity')
    rows=_observation_rows(observations);ids={r['feature_id']for r in rows}
    need(set(component_by_feature)==set(public_context_by_feature)==ids,'complete_observation_component_and_public_context_inventory_required')
    result=[]
    for row in rows:
        i=row['identity'];ep=i['session_source_epoch']
        entity={'source_asset':'DMZ.API'if i['source_family']=='api'else ep['asset_id'],
            'source_boot_id':ep['boot_id'],'source_producer_id':ep['producer_id'],
            'actual_server_session_id':i['server_session_id'],'target_scope':i['target_scope_id'],
            'reference_clock_id':i['reference_clock_id']}
        group=groups.get(canonical(entity));instant=row['timing']['scheduled_decision_epoch']
        q='unknown'if group is None else oracle.project_normalized_tick(group,decision_bracket=[instant,instant])['state']
        if q!='unknown':
            need(all(e['component_id']==component_by_feature[row['feature_id']]for e in group['entries']),
                 'reviewed_oracle_component_cannot_be_renamed_for_support')
        result.append({'feature_id':row['feature_id'],'partition':partition,'state_label':None if q=='unknown'else int(q[1]),
            'component_id':component_by_feature[row['feature_id']],
            'public_context':reference.context(public_context_by_feature[row['feature_id']])})
    return result


def annotation_inventory_sha256(annotations):return sha(sorted(annotations,key=lambda r:r['feature_id']))


def support_exit_table(observations,annotations,*,partition,expected_annotation_inventory_sha256,
        component_aliases,development_component_roots=frozenset(),capture_failures=()):
    """Machine-readable deficits; no optimizer, classifier or policy selection.

    ``component_aliases`` must be the independently reviewed actual union, not
    per-source producer/SID/run IDs. All registered roots remain in the report,
    even if their acquisition failed or produced zero usable observations.
    Optional memory support uses the unchanged numerical endpoint statistics.
    It is reported separately from primary raw/static classifier support.
    """
    need(partition in PARTS,'TEST_or_unknown_partition_not_opened_by_support_audit')
    method,parent=_policy();observations=list(observations);annotations=list(annotations)
    need(annotation_inventory_sha256(annotations)==expected_annotation_inventory_sha256,'reviewed_annotation_inventory_changed')
    need(type(component_aliases)is dict and all(type(k)is str and k and type(v)is str and v for k,v in component_aliases.items()),
         'actual_connected_component_alias_inventory_required')
    need(type(development_component_roots)is frozenset,'explicit_development_root_exclusion_required')
    if partition!='development':
        need(development_component_roots,'formal_audit_requires_actual_DEV_exclusion_inventory')
        need(not set(component_aliases.values()).intersection(development_component_roots),'old_DEVELOPMENT_roots_cannot_be_promoted_to_formal')
    rows=_observation_rows(observations)
    need(len(rows)==len(annotations),'one_reviewed_annotation_per_nonempty_observation')
    sessions={};joined=[]
    for row,annotation in zip(rows,annotations):
        need(set(annotation)=={'feature_id','partition','state_label','component_id','public_context'}and
             annotation['feature_id']==row['feature_id']and annotation['partition']==partition,'exact_original_annotation_pair_required')
        q=annotation['state_label'];need(q is None or type(q)is int and 0<=q<6,'q0_to_q5_or_unknown_required')
        need(annotation['component_id']in component_aliases,'unregistered_component_cannot_create_support')
        root=component_aliases[annotation['component_id']]
        old=sessions.setdefault(row['support_session_id'],root);need(old==root,'one_actual_SID_cannot_be_split_into_component_roots')
        joined.append(dict(row,label=q,component_id=root,context=reference.context(annotation['public_context'])))
    known=[r for r in joined if r['label']is not None]
    roots=set(component_aliases.values());families=sorted({r['identity']['source_family']for r in joined})
    per_state={str(q):{'nonempty_windows':sum(r['label']==q for r in known),
        'actual_components':len({r['component_id']for r in known if r['label']==q}),
        'component_windows':dict(sorted(Counter(r['component_id']for r in known if r['label']==q).items()))}for q in range(6)}
    family_states={f:{str(q):len({r['component_id']for r in known if r['label']==q and r['identity']['source_family']==f})for q in range(6)}for f in families}
    normal={}
    for family in families:
        normal_rows=[r for r in known if r['label']==0 and r['identity']['source_family']==family]
        counts=lambda rs:{'windows':len(rs),'sessions':len({r['support_session_id']for r in rs}),
            'components':len({r['component_id']for r in rs})}
        normal[family]={'full':counts(normal_rows),'leave_component_out':{root:counts([r for r in normal_rows if r['component_id']!=root])for root in sorted(roots)}}
        normal[family]['full_numeric_support_met']=reference._eligible(normal[family]['full'])
        normal[family]['every_leave_component_out_support_met']=all(reference._eligible(c)for c in normal[family]['leave_component_out'].values())
    grouped=defaultdict(list)
    for row in joined:grouped[canonical(row['identity'])].append(row)
    streams=[]
    for stream_id,values in sorted(grouped.items()):
        values.sort(key=lambda r:r['timing']['scheduled_decision_epoch']);i=values[0]['identity']
        need(all(b['timing']['scheduled_decision_epoch']>a['timing']['scheduled_decision_epoch']for a,b in zip(values,values[1:])),
             'duplicate_or_backwards_actual_memory_endpoint')
        streams.append({'stream_id':hashlib.sha256(stream_id).hexdigest(),
            'entity_id':sha([i['public_entity_id'],i['server_session_id'],i['session_source_epoch']]),
            'scope_id':i['target_scope_id'],'episode_id':sha([i['run_id'],i['run_origin_epoch']]),'clock_id':i['reference_clock_id'],
            'dependence_groups':{k:[values[0]['component_id']]for k in ('capture','session','identity','campaign')},
            'samples':[{'original_receipt_s':r['timing']['scheduled_decision_epoch'],'state_label':r['label'],'discontinuity':False}for r in values]})
    memory_policy=parent['temporal_policy']
    _,_,_,memory=kernels._statistics(streams,memory_policy)
    primary={'known_nonempty_windows':len(known),'actual_components_with_known_windows':len({r['component_id']for r in known}),
        'minimum_known_windows':method['classifier']['min_TRAIN_known_windows'],
        'minimum_actual_components':method['classifier']['min_TRAIN_actual_components'],
        'minimum_components_per_state':method['classifier']['min_components_per_state']}
    primary['numeric_support_met']=(len(known)>=primary['minimum_known_windows'] and
        primary['actual_components_with_known_windows']>=primary['minimum_actual_components'] and
        all(v['actual_components']>=primary['minimum_components_per_state']for v in per_state.values()))
    quality=defaultdict(lambda:defaultdict(set))
    for row in known:
        stratum=next((key for key in ('sparse_n1','sparse_n2','sparse_n3plus')if row['quality'].get(key)==1.),'quality_unresolved')
        quality[stratum][str(row['label'])].add(row['component_id'])
    return {'kind':'actual_nonempty_source_phase_support_exit_v4','partition':partition,'method_profile_raw_sha256':METHOD_SHA,
        'registered_actual_component_roots':sorted(roots),'registered_actual_component_count':len(roots),
        'nonempty_feature_windows':len(joined),'unknown_label_nonempty_windows':len(joined)-len(known),
        'state_component_window_table':per_state,'family_state_component_table':family_states,'normal_reference_support':normal,
        'observed_quality_state_component_counts':{s:{q:len(v)for q,v in states.items()}for s,states in sorted(quality.items())},
        'quality_count_scope':'observed_sparsity_only_not_full_CALIBRATION_POLICY_family_context_fallback_strata_or_readiness',
        'minimum_CALIBRATION_POLICY_components_per_state_and_quality_stratum':method['quality']['min_CALIBRATION_and_POLICY_components_per_state_and_quality_stratum'],
        'primary_support':primary,'elapsed_memory_support':memory,
        'elapsed_memory_numeric_support_met':kernels._support_met(memory,memory_policy),
        'elapsed_memory_identifiability_or_optimizer_fitted':False,'capture_failures':list(capture_failures),
        'source_admission_or_component_authority_authenticated_here':False,
        'empty_or_missing_registered_ticks_must_be_reported_separately':True,
        'DEV_can_authorize_formal_training':False,'model_fits':0,'TEST_opened':False}
