"""Audit locked predictions without needing a private archive."""
import unittest
import score176 as a
import score176b as b


class Integrity(unittest.TestCase):
    def test_no_lost_row_can_be_a_base_guess(self):
        record = a.c.model.stored([(1,)*8])
        with self.assertRaises(ValueError):
            dict(a.views(record,{0}))
        self.assertEqual(dict(a.views(record,set()))['both'],(1,))

    def test_no_extra_vote_or_broken_fingerprint(self):
        record = a.c.model.stored([(63,63,3,7,3,2,2,1)])
        self.assertEqual(dict(a.views(record,{0}))['both'], (63,))
        with self.assertRaises(ValueError):
            dict(a.views(record,set()))
        with self.assertRaises(ValueError):
            dict(a.views(['mismatch',record[1]],{0}))

    def test_containment_and_inconsistent_current_object(self):
        a.plan.validate((7,3,5,1,4,2),1)
        for mask in ((7,3,5,1,2,2),(7,3,5,1,4,4),(7,3,5,1,4,64)):
            with self.assertRaises(ValueError):
                a.plan.validate(mask,1)
        with self.assertRaises(ValueError):
            a.plan.validate((7,3,5,1,4,2),2)

    def test_no_gains_on_visible_and_no_information(self):
        current,extra = a.forecasts(),b.forecasts()
        for key,(n,*trace) in extra['entries'].items():
            i,mode = key.split('/')
            _,d = current['entries']['r08b/'+i]
            ref = a.c.recover(d[mode][1:],8)
            lost = {j for j,v in enumerate(a.c.r.losses(len(ref[0]),mode,int(i))) if v}
            self.assertEqual(n,len(lost))
            answers = dict(a.views(d[mode][1:],lost))
            base,both,safe,repeat,_,flip,novel = a.c.recover(trace,7)
            self.assertEqual(base,answers['base'])
            self.assertEqual(both,answers['both'])
            for j in range(len(base)):
                if j not in lost:
                    self.assertEqual({base[j],both[j],safe[j],repeat[j],flip[j],novel[j]},{base[j]})
                    continue
                actual = ref[-1][j]
                for value in (repeat[j],safe[j],flip[j],novel[j]):
                    self.assertEqual(value & actual,actual)
                self.assertEqual(safe[j],a.singleton(ref[2][j]|ref[3][j]))
                if both[j]!=63:
                    self.assertEqual(repeat[j],both[j])

    def test_compared_on_same_phase_tasks_and_no_cross_archive_pass(self):
        d = a.c.read('score176')
        self.assertEqual(d['checks'],a.criteria(d['scores'],d['pairs']))
        self.assertFalse(any(x['relative'] for x in d['checks'].values()))
        self.assertEqual(d['unbound'],dict(test=314,r06=1950,r08b=0))
        for mode in b.MODES:
            values = d['scores']['r08b/'+mode+'/both']
            self.assertEqual(values['all']['total'],sum(values[f'q{i}']['total'] for i in range(6)))
            self.assertEqual(d['pairs'][mode+'/both']['all']['n'],328)
            self.assertEqual(d['scores']['r08b/'+mode+'/base'],d['scores']['r08b/'+mode+'/empty'])
        self.assertIsNone(d['corporate_validation'])
        self.assertIsNone(d['receipt_times'])

    def test_thresholds_without_time_do_not_make_a_validated_result(self):
        d = a.c.read('score176b')
        for mode,expected in zip(b.MODES,(131,126),strict=True):
            tag = mode+'/repeat'
            self.assertEqual(d['scores'][tag]['q4']['right'],expected)
            for i in range(6):
                cell = d['scores'][tag][f'q{i}']
                self.assertGreaterEqual(5*cell['right'],4*cell['total'])
                self.assertLessEqual(20*cell['excluded'],cell['total'])
            self.assertGreater(d['scores'][tag]['all']['introduced'],0)
            self.assertFalse(d['checks'][tag]['to_base']['relative'])
            self.assertEqual(d['scores'][mode+'/resilient']['all']['introduced'],0)
            self.assertEqual(d['checks'][mode+'/resilient']['to_base']['phase_change'][1:],[0]*5)
        self.assertIsNone(d['receipt_times'])
        self.assertIsNone(d['corporate_validation'])
