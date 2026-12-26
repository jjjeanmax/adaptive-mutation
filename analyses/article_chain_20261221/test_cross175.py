"""Regression checks independent of local service clocks and private sources."""
import unittest
from collections import Counter, defaultdict
from types import SimpleNamespace
import crossfit175 as fit
import crosscapture175 as base
import crossscore175 as score
import scoreconfirmed175 as confirmed


class ChangeEvidence(unittest.TestCase):
    def test_selected_grid_and_gate(self):
        model = fit.read('crossmodel175')
        self.assertEqual(fit.digest(fit.HERE/'crossmodel175.json'),base.MODEL)
        cut, train = max(model['grid'],key=lambda x:x[1]['numerator'])
        self.assertEqual((cut,train),(model['cutoff'],model['train']))
        self.assertEqual(cut,140_000_000)
        self.assertEqual(train['hits'],[31,5586,0,0,0,0])
        self.assertEqual(model['validation']['hits'],[45,5559,0,0,0,0])
        self.assertEqual(len(model['leave']),18)
        for group in [train,*model['leave'],model['validation']]:
            self.assertTrue(group['allowed'])
            self.assertLessEqual(group['hits'][0]*20,group['total'][0])

    def test_minimum_tied_threshold(self):
        cell = Counter({(2_000_000,1):10,(80_000_000,0):10})
        self.assertEqual(fit.choose({'a':cell,'b':cell})[0],10_000_000)
        self.assertFalse(fit.summary(cell,80_000_000)['allowed'])
        with self.assertRaises(ValueError):
            fit.choose({'a':cell})

    def test_reject_incompatible_refinement(self):
        for old,new in ((1,2),(4,2),(3,1),(2,3)):
            with self.assertRaises(ValueError):
                score.outcome([1],[new],[old],defaultdict(Counter))
        stat = defaultdict(Counter)
        score.outcome([2,0,1],[2,2,2],[6,6,6],stat)
        self.assertEqual([stat['all'][key] for key in ('introduced','already_wrong','gain')],[1,1,1])

    def test_tied_first_requires_agreement(self):
        stat = defaultdict(Counter)
        chunk = SimpleNamespace(phase=1,start=100,calls=range(4))
        score.transitions(stat,[chunk],[(100,),(110,),(110,),(111,)],{1},[2,63,2,2])
        self.assertEqual(stat['q1']['first_right'],0)
        self.assertEqual(stat['q1']['first_disagree'],1)
        self.assertEqual(stat['q1']['visible_right'],1)
        self.assertEqual(stat['q1']['within'],1)

    def test_seals_and_no_borrowed_clocks(self):
        for source,seal,result in (('crosssealed175',score.SEAL,'crossscore175'),
                                   ('confirmed175',confirmed.SEAL,'scoreconfirmed175')):
            report = fit.read(result)
            self.assertEqual(fit.digest(fit.HERE/(source+'.json')),seal)
            self.assertEqual(report['seal'],seal)
            self.assertIsNone(report['receipt_times'])
            self.assertIsNone(report['corporate_validation'])
            for ctrl in report['controls']['single'].values():
                self.assertFalse(any(row['passed'] for row in ctrl.values()))

    def test_confirmations_do_not_pass_both_modes(self):
        report = fit.read('scoreconfirmed175')
        other = fit.read('crossscore175')
        for mode in ('single','bursts','clean'):
            for data in ('test','r06','r08b'):
                tag = data+'/'+mode+'/base'
                self.assertEqual(report['scores'][tag],other['scores'][tag])
        for method in ('one','two'):
            self.assertFalse(all(report['passed'][mode+'/'+method]['relative']
                                 for mode in ('single','bursts')))
        self.assertEqual(report['scores']['r06/single/one']['q0']['introduced'],1)
        self.assertEqual(report['pairs']['single/one']['all']['gain'],4)
        self.assertEqual(other['scores']['r08b/single/chosen']['q2']['introduced'],11)

    def test_all_offsets_score_both_sides(self):
        report = fit.read('scoreconfirmed175')
        self.assertEqual(len(report['shifts']),180)
        for method,expected in [('one',33),('two',32)]:
            tags = [key for key in report['shifts'] if key.endswith('/'+method)]
            self.assertEqual(len(tags),60)
            self.assertEqual(sum(report['shifts'][t]['all']['introduced']>0 for t in tags),expected)
            for tag in tags:
                row = report['shifts'][tag]
                self.assertEqual(row['all']['introduced'],row['q2']['introduced'])
                self.assertEqual(row['all']['total'],6088)
                self.assertEqual(report['shift_pairs'][tag]['n'],328)
                self.assertEqual(report['shift_pairs'][tag]['gain']>0,method=='one')
