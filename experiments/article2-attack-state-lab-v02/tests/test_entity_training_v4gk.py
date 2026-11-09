"""Small SOFTWARE reservation guards; no actual source or numerical fit."""
from pathlib import Path
import sys,unittest
from unittest.mock import patch
LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/'deployment/eve-ng-operator'),str(LAB/'deployment/corporate-services-v4'),str(Path(__file__).parent)]
import entity_training_v4gk as training
import entity_runtime_v4g as G

class TRAINBoundaryTests(unittest.TestCase):
    def options(self):
        return dict(partition='train',classifier_variant='base',
            expected_original_TRAIN_digest='a'*64,expected_selected_TRAIN_digest='b'*64,
            expected_recipe_sha256_by_family={},classifier_provenance={},memory_provenance={},
            reference_clock_id='SOFTWARE-clock',software_fixture=True)
    def test_non_TRAIN_partition_cannot_reach_selection_or_model_fit(self):
        for partition in('calibration','policy','test','development'):
            with self.subTest(partition=partition),patch.object(training.runtime,'training_selection')as selection,\
                 patch.object(training.estimator,'fit')as numeric:
                with self.assertRaisesRegex(ValueError,'training_requires_TRAIN'):
                    training.fit([],[],**{**self.options(),'partition':partition})
                selection.assert_not_called();numeric.assert_not_called()
    def test_independently_reserved_selected_digest_precedes_any_numeric_fit(self):
        # A SOFTWARE orchestration stub reports a selection differing from the
        # separately reserved caller digest. It is not an observation token or
        # model artifact. Even that apparent successful selection cannot fit.
        selected={'original_TRAIN_inventory_sha256':'a'*64,'selected_TRAIN_inventory_sha256':'c'*64}
        with patch.object(training.runtime,'training_selection',return_value=([],[],selected)),\
             patch.object(training.estimator,'fit')as numeric,\
             patch.object(training.memory_tools.numerical,'fit_memory')as memory:
            with self.assertRaisesRegex(ValueError,'selected_TRAIN_inventory_required'):
                training.fit([],[],**self.options())
            numeric.assert_not_called();memory.assert_not_called()
    def test_only_identical_same_type_quality_copies_collapse_not_original_rows(self):
        class QualityStub:
            # Helper-only SOFTWARE value, never a sealed source capability or
            # accepted input to runtime.project(). Ordering differs, canonical
            # bytes do not. No observation/model/annotation is deduplicated.
            def __init__(self,value):self.value=value
            def record(self):return self.value
        value={'run':{'run_id':'SOFTWARE-run'},'source_epoch':{'producer_id':'SOFTWARE-source'},'marker':1}
        first=QualityStub(value);copy=QualityStub(dict(reversed(list(value.items()))))
        self.assertEqual(G._deduplicate_qualities([first,copy]),(first,))
        class DifferentType(QualityStub):pass
        self.assertEqual(len(G._deduplicate_qualities([first,DifferentType(value)])),2)
    def test_conflicting_records_for_one_epoch_remain_a_hard_one_match_refusal(self):
        class QualityStub:
            def __init__(self,marker):self.marker=marker
            def record(self):return {'run':{'run_id':'SOFTWARE-run'},'source_epoch':{'producer_id':'SOFTWARE-source'},'marker':self.marker}
            def matches(self,identity):return identity['run_id']=='SOFTWARE-run'
            def breaks_between(self,*args):return []
        values=G._deduplicate_qualities([QualityStub(1),QualityStub(2)])
        self.assertEqual(len(values),2)
        with self.assertRaisesRegex(ValueError,'one_genuine_quality'):
            G._breaks({'run_id':'SOFTWARE-run','source_family':'api'},1.,2.,values)

if __name__=='__main__':unittest.main(verbosity=2)
