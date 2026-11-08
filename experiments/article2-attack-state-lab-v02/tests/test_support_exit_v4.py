"""Software-only support counts: no model fit, guests or measured accuracy."""
import copy
import hashlib
from pathlib import Path
import sys
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/'deployment/corporate-cohort-v4'),str(Path(__file__).parent)]
import support_exit_v4 as support
from test_reference_crossfit_v4 import inventory,CTX


class SupportExitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.observations,cls.annotations=inventory()
    def table(self,annotations=None,**changes):
        ann=copy.deepcopy(self.annotations if annotations is None else annotations)
        partition=changes.pop('partition','development')
        for a in ann:a['partition']=partition
        options={'partition':partition,'expected_annotation_inventory_sha256':support.annotation_inventory_sha256(ann),
            'component_aliases':{'C-'+str(i):'C-'+str(i)for i in range(4)}}
        options.update(changes)
        return support.support_exit_table(self.observations,ann,**options)
    def test_counts_keep_registered_components_without_claiming_six_state_readiness(self):
        result=self.table()
        self.assertEqual(result['nonempty_feature_windows'],120)
        self.assertEqual(result['state_component_window_table']['0']['actual_components'],4)
        self.assertEqual(result['elapsed_memory_support']['pairs_per_left_state'],[80,0,0,0,0,0])
        self.assertFalse(result['primary_support']['numeric_support_met'])
        self.assertFalse(result['elapsed_memory_numeric_support_met'])
        self.assertTrue(result['normal_reference_support']['api']['every_leave_component_out_support_met'])
        self.assertFalse(result['DEV_can_authorize_formal_training']);self.assertEqual(result['model_fits'],0)
    def test_renamed_holding_episodes_collapse_to_one_actual_root(self):
        result=self.table(component_aliases={'C-'+str(i):'original-root'for i in range(4)})
        self.assertEqual(result['registered_actual_component_count'],1)
        self.assertEqual(result['state_component_window_table']['0']['actual_components'],1)
        self.assertEqual(result['elapsed_memory_support']['components_per_left_state'][0],1)
        self.assertFalse(result['normal_reference_support']['api']['full_numeric_support_met'])
    def test_unknown_middle_endpoint_breaks_both_adjacent_memory_pairs(self):
        ann=copy.deepcopy(self.annotations);ann[1]['state_label']=None
        result=self.table(ann)
        self.assertEqual(result['unknown_label_nonempty_windows'],1)
        self.assertEqual(result['elapsed_memory_support']['pairs_per_left_state'][0],78)
        self.assertEqual(result['elapsed_memory_support']['skipped']['unknown_endpoint'],1)
    def test_old_DEV_root_cannot_be_relabelled_TRAIN_and_TEST_not_opened(self):
        with self.assertRaisesRegex(ValueError,'DEV_exclusion'):
            self.table(partition='train')
        with self.assertRaisesRegex(ValueError,'DEVELOPMENT_roots'):
            self.table(partition='train',development_component_roots=frozenset({'C-0'}))
        with self.assertRaisesRegex(ValueError,'TEST_or_unknown'):
            self.table(partition='test')
    def test_original_observation_cannot_be_repeated_or_detached_dict(self):
        ann=copy.deepcopy(self.annotations);ann[0]['partition']='development'
        options={'partition':'development','expected_annotation_inventory_sha256':support.annotation_inventory_sha256(ann[:1]),'component_aliases':{'C-0':'C-0'}}
        with self.assertRaisesRegex(ValueError,'sealed_nonempty'):
            support.support_exit_table([self.observations[0].record()],ann[:1],**options)
        with self.assertRaisesRegex(ValueError,'window_repeated'):
            support.support_exit_table([self.observations[0]]*2,ann[:1]*2,
                **dict(options,expected_annotation_inventory_sha256=support.annotation_inventory_sha256(ann[:1]*2)))
    def test_original_scheduled_tick_uses_scoped_reviewed_phase_and_horizon(self):
        observations=self.observations[:1];row=observations[0].record();i=row['identity'];ep=i['session_source_epoch']
        entity={'source_asset':'DMZ.API','source_boot_id':ep['boot_id'],'source_producer_id':ep['producer_id'],
            'actual_server_session_id':i['server_session_id'],'target_scope':i['target_scope_id'],'reference_clock_id':i['reference_clock_id']}
        group={'entity':entity,'status':'reviewed_entries_available','reason':None,
            'entries':[{'state':'q1','component_id':'C-0','entity':entity,'entry_bracket':[100.5,100.6],'oracle_receipt_sha256':'a'*64}],
            'exclusive_end_or_horizon':{'occurrence_bracket':[103.,103.1]}}
        value={'kind':'offline_reviewed_attained_phase_entries_v4','policy_id':support.oracle.POLICY_ID,'entities':[group]}
        raw=support.canonical(value);options={'normalized_raw':raw,'expected_normalized_sha256':hashlib.sha256(raw).hexdigest(),
            'component_by_feature':{row['feature_id']:'C-0'},'public_context_by_feature':{row['feature_id']:CTX},'partition':'development'}
        self.assertEqual(support.annotations_at_original_ticks(observations,**options)[0]['state_label'],1)
        options['component_by_feature'][row['feature_id']]='renamed-root'
        with self.assertRaisesRegex(ValueError,'component_cannot_be_renamed'):
            support.annotations_at_original_ticks(observations,**options)
        options['component_by_feature'][row['feature_id']]='C-0'
        group['exclusive_end_or_horizon']['occurrence_bracket']=[101.9,102.1]
        raw=support.canonical(value);options.update(normalized_raw=raw,expected_normalized_sha256=hashlib.sha256(raw).hexdigest())
        self.assertIsNone(support.annotations_at_original_ticks(observations,**options)[0]['state_label'])
    def test_no_observations_is_zero_support_with_failure_preserved(self):
        result=support.support_exit_table([],[],partition='development',expected_annotation_inventory_sha256=support.annotation_inventory_sha256([]),
            component_aliases={'attempt-1':'original-root'},capture_failures=[{'reason':'source_HOLD'}])
        self.assertEqual(result['registered_actual_component_count'],1);self.assertEqual(result['nonempty_feature_windows'],0)
        self.assertEqual(result['capture_failures'],[{'reason':'source_HOLD'}]);self.assertFalse(result['primary_support']['numeric_support_met'])


if __name__=='__main__':unittest.main()
