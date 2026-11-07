"""Component provenance cannot weaken the frozen collection constraints."""
import copy
from dataclasses import replace
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import api_development_components_v4 as dev

class ComponentCollectionTests(unittest.TestCase):
    def setUp(self):
        self.component=str(uuid.uuid4());self.capture=str(uuid.uuid4());self.pins={'SOC':'SHA256:'+'A'*43,'INTERNAL':'SHA256:'+'B'*43}
        self.plan={'kind':'prospective_actual_component_plan_v4','status':'PLAN_only_no_actual_actors_sources_or_GT','components':[{'component_id':self.component,'capture_root_id':self.capture,'partition':'development'}]}
    def config(self):return dev.config_for_component(self.plan,self.component,host_key_fingerprints=self.pins)
    def test_component_label_is_bound_without_repainting_old_capacity_arms(self):
        c=self.config();self.assertEqual(c.planned_arm_label,'component-'+self.component);self.assertEqual(c.run_id,self.capture)
        for change in({'component_id':str(uuid.uuid4())},{'capture_root_id':str(uuid.uuid4())},{'planned_arm_label':'own-20'},{'reference_clock_id':'unreserved-clock'}):
            with self.assertRaises(ValueError):replace(c,**change).validate()
    def test_base_pin_and_route_guards_are_still_enforced(self):
        c=self.config()
        for change in({'expected_host_key_fingerprints':{'SOC':'untrusted','INTERNAL':'SHA256:'+'B'*43}},{'route':('INTERNAL',)},{'prior_producer_ids':('duplicate','duplicate')}):
            with self.assertRaises(ValueError):replace(c,**change).validate()
    def test_formal_or_missing_component_never_selected(self):
        p=copy.deepcopy(self.plan);p['components'][0]['partition']='test'
        with self.assertRaises(ValueError):dev.config_for_component(p,self.component,host_key_fingerprints=self.pins)
        with self.assertRaises(ValueError):dev.config_for_component(self.plan,str(uuid.uuid4()),host_key_fingerprints=self.pins)
    def test_dispatch_preserves_original_collector_and_unmodified_config(self):
        c=self.config();calls=[]
        with patch.object(dev.base,'collect_api_development_v4',side_effect=lambda *a,**kw:calls.append((a,kw))or'original-outcome'):
            self.assertEqual(dev.collect_api_component_v4('source',config=c,output_directory='capture'),'original-outcome')
        self.assertIs(calls[0][1]['config'],c);self.assertEqual(calls[0][1]['config'].planned_arm_label,'component-'+self.component)
        self.assertIs(dev.verify_api_component_v4,dev.base.verify_api_development_collection_v4)
    def test_component_or_private_trajectory_does_not_enter_detector_profile(self):
        c=self.config();api=dev.base.api_provider();metadata={'legacy_metadata_v2':{'issuer_id':'issuer','public_key_sha256':'b'*64}};source={'boot_id':str(uuid.uuid4()),'producer_enrollment_raw_sha256':'c'*64,'source_sha256':{},'unit_sha256':'d'*64};profile=dev.base._profile(api,source,metadata,c,dev.base.CollectionPolicyV4(),100.)
        rendered=str(profile);self.assertNotIn(self.component,rendered);self.assertNotIn(c.planned_arm_label,rendered);self.assertNotIn('trajectory',rendered);self.assertEqual(profile['api_capture_admission_v3']['run_id'],c.run_id)

if __name__=='__main__':unittest.main()
