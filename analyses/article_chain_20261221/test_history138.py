"""Checks for training and sealed scores with no access to the private sources."""
from fractions import Fraction
import unittest
import measure138 as m
import score138 as s
import sensitivity138 as b
from phase_request_history import ALL, Query, Histories, Completion


class ReplayTest(unittest.TestCase):
    def test_seal(self):
        weights, cutoff = m.weights()
        self.assertEqual(len(weights),6)
        self.assertEqual(cutoff,530000)
        self.assertEqual(m.digest(m.HERE/(m.TRACE+'.json')),s.PIN)
        tape = m.read(m.TRACE)
        self.assertEqual(len(tape['runs']),12)
        self.assertTrue(all(len(r)==9 for r in tape['runs']))
        self.assertEqual(tape['code'],m.digest(m.Path(m.__file__)))
        self.assertEqual(tape['weights'],m.MODEL_SHA)
        d = m.read('result138')
        self.assertEqual(d['capture'],s.PIN)
        self.assertEqual(d['source'],m.digest(m.Path(s.__file__)))
        self.assertEqual(m.read('sensitivity138_result')['source'],m.digest(m.Path(b.__file__)))

    def test_scored_totals(self):
        d = m.read('result138')
        for k,r in d['counts'].items():
            for kind in ('n','right','excluded','unknown','timely'):
                self.assertEqual(r['all'][kind],sum(r['phase/'+str(i)][kind] for i in range(6)))
                self.assertEqual(r['all'][kind],sum(r['client/'+a][kind] for a in ('agent','legit')))
            self.assertEqual(d['passed'][k]['timely'],[])
            self.assertEqual(r['all']['n'],6088)
            self.assertLessEqual(r['all']['timely'],400)
        r = d['counts']['clean/lineage']
        self.assertEqual(r['all']['right'],5892)
        self.assertEqual(r['all']['timely'],389)
        self.assertEqual(r['client/legit']['excluded'],3)

    def test_grouped_prediction_has_no_access_to_current_status(self):
        params = m.weights()
        rows = [(10,('1','a',0,'GET'),('a',200)),(10,('2','a',1,'POST'),('a',401))]
        for view in m.VIEWS:
            trace, answers = m.replay(rows,'clean',0,view,params)
            self.assertEqual(m.replay(rows,'clean',0,view,params,trace)[1],answers)
            changed = [(t,q,(a,500)) for t,q,(a,s) in rows]
            self.assertEqual(m.replay(changed,'clean',0,view,params,trace)[1],answers)
            self.assertEqual(answers[1][1],m.predict(*params,Histories(view).snapshot(
                10, Query('2','a',1,'POST'))))

    def test_tied_labels_do_not_disappear(self):
        run = dict(truth=[dict(time_s=0,state=0),dict(time_s=1,state=1)],
                   clients=[dict(time_s=1,actor='agent',status=200,actual_response_binding=dict(
                       request_id='r',prior_session_id='p',server_session_id='t'))],
                   observation_end_s=24,
                   events=[dict(source='http',target='a',request_id='r',received_s=1,status=200,
                           server_session_before_id='p',server_session_after_id='t',
                           method='GET',path='b',bytes=1)])
        record, = s.reference(run)
        self.assertEqual(record[3:6],(1,0,True))
        self.assertEqual(record[0],record[1])
        run['clients'][0]['actual_response_binding']['prior_session_id']='wrong'
        with self.assertRaises(ValueError):
            s.reference(run)

    def test_exact_probability_and_missing(self):
        d = s.reliability({((1,1,0,0,0,0),1):1,((),2):1})
        self.assertEqual(Fraction(d['brier']),Fraction(2,3))
        self.assertEqual(d['unique_peak'],0)
        self.assertEqual(d['support'],1)

    def test_pairing_reuses_neither_call_nor_interval(self):
        def row(actor,num,edge=False):
            return 0,1,actor,0,0,edge,3,num,('a','b','GET',200,4),2
        rows=[row('legit',1),row('agent',2),row('agent',1,True),row('agent',1)]
        self.assertEqual(list(s.matching(rows,False)),[(3,0,2)])
        self.assertEqual(list(s.matching(rows,True)),[(3,0,3)])

    def test_fault_with_complete_binding(self):
        rows=[(1,('1','a',1,'POST'),('b',200)),(1,('2','c',2,'GET'),('c',200)),
              (2,('3','b',3,'GET'),('b',200))]
        r=b.counterfactual(rows,[(0,0,'legit',0)]*3,*m.weights())
        self.assertEqual([r[k]['n'] for k in ('real','counterfactual')],[1,1])


if __name__ == '__main__':
    unittest.main()
