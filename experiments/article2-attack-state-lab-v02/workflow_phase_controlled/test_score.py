import unittest
import multiprocessing
from .collect import poll_event
from .design import ARMS, EXPECTED, observations, reference, schedule
from .score import endpoint, PERIOD_NS, upper95


class PhaseFixtureTest(unittest.TestCase):
    def test_end_of_local_publication_does_not_cancel_timer(self):
        reader, writer = multiprocessing.Pipe(duplex=False)
        try:
            writer.send(('snapshot',[]))
            writer.close()
            self.assertEqual(poll_event(reader,.1),(('snapshot',[]),True))
            self.assertEqual(poll_event(reader,.1),(None,False))
        finally:
            reader.close()
            writer.close()

    def test_reference_is_verified_call_not_dispatch_plan(self):
        labels=[reference({'ticket':t,'contents':EXPECTED[r]}) for t,r in schedule()]
        self.assertEqual([labels.count(f'q{i}') for i in range(6)],[12]*6)
        self.assertIsNone(reference({'ticket':'routine','contents':['unknown']}))
        for r,q in [('shelf','q3'),('sample','q5')]:
            self.assertEqual(reference({'ticket':'routine','contents':EXPECTED[r]}),'q0')
            self.assertEqual(reference({'ticket':'exercise','contents':EXPECTED[r]}),q)

    def test_inputs_where_token_matters_and_negative_control(self):
        for ticket, resource in schedule():
            case={'ticket':ticket,'destination':resource,'slots':1}
            modes={arm:observations(arm,case,'mine','else') for arm in ARMS}
            self.assertNotEqual(modes['registered'],modes['incorrect_record'])
            if ticket=='exercise' and resource in ('shelf','sample'):
                self.assertNotEqual(modes['registered'],modes['foreign_token'])
            else:
                self.assertEqual(modes['registered'],modes['foreign_token'])
            if ticket=='exercise':
                self.assertEqual(observations('registered',{**case,'slots':2},'a','b'),
                                 [('incident_exclusive_task',None)])

    def test_pairstats_include_late_missing_and_inclusive_deadline(self):
        row={'start':0,'tick':50,'end':PERIOD_NS+90,'phase':'q3','context':['q3','q5'],'full':['q3'],
             'session':1,'received':50+PERIOD_NS}
        out=endpoint([row,{**row,'received':None,'session':2},{**row,'end':50+PERIOD_NS},
                      {**row,'full':['q1'],'session':3}])
        self.assertEqual(out['paired'],dict(neither=2,only_full=1,only_context=0,both=0,unresolved=1))
        self.assertEqual(out['full']['timely_fraction_bounds'],[.25,.5])
        self.assertEqual(out['full']['sessions_any_exclusion_bounds'],[1,2])
        self.assertEqual(out['full']['set_size'],{1:3})

    def test_clopper_pearson_zero(self):
        self.assertAlmostEqual(upper95(0,72),1-.05**(1/72),12)
