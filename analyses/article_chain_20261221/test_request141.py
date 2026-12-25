from collections import Counter
import unittest

import request141 as f
import recover141 as a
import score141 as s
import timepair141 as t


class StructuralReplay(unittest.TestCase):
    def test_tied_ticks(self):
        rows = [(1,('a','s',0,'GET'),('s',200)),(1,('b','s',1,'GET'),('s',503)),
                (2,('c','s',1,'GET'),('s',404))]
        x,y,z = f.vectors(rows)
        self.assertEqual(x,y)
        self.assertNotEqual(x,z)
        self.assertEqual([x,y,z],list(f.vectors([(tick,q,(e,None)) for tick,q,(e,_) in rows])))

    def test_sealed(self):
        main,aux = s.sealed()
        self.assertEqual(len(main),36+216+12+690)
        self.assertEqual(len(aux),12*len(a.MODES)*len(a.SOURCES))
        self.assertEqual(len(f.fitted()[0]),6)
        for key in ('test','r06','r08b'):
            data = f.read('result141')['groups']
            for name in s.VARIANTS:
                full = data[key+'/all/'+name]
                self.assertEqual(full['right']+full['ambiguous']+full['excluded'],full['n'])
                for field in ('n','right','excluded','ambiguous'):
                    self.assertEqual(full[field],sum(data[f'{key}/q{q}/{name}'][field] for q in range(6)))

    def test_causal_service_record(self):
        src = dict(request_id='r',server_session_before_id='a',server_session_after_id='b',
                   target_scope_id='scope',received_s=1,session_binding_status='actual_server_request_session')
        http = dict(src,source='http',target='scope',method='POST',status=401)
        good = dict(src,source='auth',success=True)
        for extra,expected in (([],None),([good],True),([good,good],None),
                ([dict(good,received_s=2)],None),([dict(good,server_session_after_id='z')],None),
                ([dict(good,success=False)],False)):
            self.assertEqual(next(a.support([http,*extra]))[2],expected)
        peer = dict(src,source='http',target='peer',method='POST',request_id='other',status=200,bytes=3)
        flow = dict(src,source='flow',downstream_request_id='other',bytes=3)
        self.assertTrue(next(a.support([http,flow,peer]))[2])
        for partner in (dict(peer,method='GET'),dict(peer,bytes=4),dict(peer,request_id='third')):
            self.assertIsNone(next(a.support([http,flow,partner]))[2])

    def test_nested_and_dedup(self):
        rows = [('server',1,('GET',200,3,7)),('client',1,('GET',200,2,7))]
        a0 = t.compare(rows,Counter())['comparison']
        self.assertEqual(a0['inside'],1)
        self.assertEqual(a0['inside_with_earlier_end'],0)
        self.assertEqual(t.compare(rows+rows[:1],Counter())['comparison']['pairs'],0)
        c = Counter()
        t.audit(c,('GET',200,2,7),('GET',500,1,9))
        self.assertEqual((c['both_overruns'],c['classes_disagree'],c['inside']),(1,1,0))

    def test_archive_totals(self):
        d = f.read('pairs141')
        self.assertEqual(d['program'],f.digest(f.HERE/'timepair141.py'))
        x = d['comparison']
        self.assertEqual(x['pairs'],x['inside']+x['starts_before']+x['ends_later']-x['both_overruns'])
        self.assertEqual(x['inside_with_earlier_end'],x['inside_with_slack_0ns'])
        self.assertEqual(x['both_success']+x['both_non_success']+x['classes_disagree'],x['pairs'])
