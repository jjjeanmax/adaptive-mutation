"""DEV component metadata adapter over the frozen, genuine API V4 collector.

Reuse its prospective 40-poll/two-second acquisition policy unchanged. The
historical policy name contains ``capacity``; it is an acquisition schedule,
not an experiment label or an attack-state annotation. No source, clock,
admission, refusal, client or service implementation is replaced here.
"""
from __future__ import annotations
from dataclasses import dataclass, replace
import hashlib
from pathlib import Path
import re
import sys
import uuid

HERE=Path(__file__).resolve().parent
BASE_SHA='6e2d5aa8417a073d3381445fcba3c45e2555b503ec87731c677fcc6848779748'
if str(HERE)not in sys.path:sys.path.insert(0,str(HERE))
import api_development_collection_v4 as base
if Path(base.__file__).resolve()!=HERE/'api_development_collection_v4.py'or hashlib.sha256(Path(base.__file__).read_bytes()).hexdigest()!=BASE_SHA:raise ValueError('frozen_API_collector_required')

REFERENCE_CLOCK='Windows-GetSystemTimePreciseAsFileTime-DEV-V4'

def identifier(value):
    base.require(type(value)is str and str(uuid.UUID(value))==value and uuid.UUID(value).int>0,'canonical_component_root_UUID_required')
    return value

@dataclass(frozen=True)
class ComponentCollectionConfigV4(base.CollectionConfigV4):
    component_id:str=''
    capture_root_id:str=''
    provenance_kind:str='prospective_DEV_component_API_acquisition_not_state_or_GT'

    def validate(self):
        identifier(self.component_id);identifier(self.capture_root_id)
        base.require(self.run_id==self.capture_root_id and self.planned_arm_label=='component-'+self.component_id,'fixed_component_capture_binding_required')
        base.require(self.provenance_kind=='prospective_DEV_component_API_acquisition_not_state_or_GT'and self.reference_clock_id==REFERENCE_CLOCK,'explicit_DEV_provenance_and_reference_clock_required')
        # Reuse all existing route/pin/address/producer guards. The temporary
        # compatibility label is never collected, saved or sent to a client.
        base.CollectionConfigV4.validate(replace(self,planned_arm_label='own-1'))
        return self

def config_for_component(cohort,component_id,*,host_key_fingerprints,prior_producer_ids=()):
    """Bind one reserved DEVELOPMENT component; does not authorize execution."""
    identifier(component_id)
    base.require(type(cohort)is dict and cohort.get('kind')=='prospective_actual_component_plan_v4'and cohort.get('status')=='PLAN_only_no_actual_actors_sources_or_GT','original_prospective_cohort_required')
    rows=[c for c in cohort['components']if c['component_id']==component_id]
    base.require(len(rows)==1 and rows[0]['partition']=='development','one_reserved_DEVELOPMENT_component_required')
    c=rows[0];identifier(c['capture_root_id'])
    return ComponentCollectionConfigV4(run_id=c['capture_root_id'],planned_arm_label='component-'+component_id,reference_clock_id=REFERENCE_CLOCK,expected_host_key_fingerprints=dict(host_key_fingerprints),prior_producer_ids=tuple(prior_producer_ids),component_id=component_id,capture_root_id=c['capture_root_id']).validate()

def collect_api_component_v4(*args,config,**kwargs):
    base.require(type(config)is ComponentCollectionConfigV4,'actual_component_config_required')
    config.validate()
    return base.collect_api_development_v4(*args,config=config,**kwargs)

# Verification remains the original immutable V3 provider path. An adapter
# cannot turn an arbitrary input dictionary into a VerifiedAPIBatchV3.
verify_api_component_v4=base.verify_api_development_collection_v4
