"""Verify the frozen observations and the assumptions of the narrow read path."""
from copy import deepcopy
import unittest

import score205 as a
import score205b as b
from score205b import m, ALL, LIMIT

SCOPE = 'line','job',1
F = m.Work(*SCOPE,'first',0,0)
S = m.Work(*SCOPE,'next',1,1)
ORDER = m.Order(SCOPE,'line','first','next',(0,1),m.CONSUMER,5,20)
OPEN = (ALL,)*4
VALID = (3,2,2,1)


def field(w):
    return m.Intake(m.Query(w.request,w.session,w.resource,'GET'),w.service)


def first(kind=True,code=200,extra=()):
    obj = m.FirstRead(SCOPE,m.CONSUMER)
    fields = (F,*extra)
    initial = obj.begin(6,tuple(map(field,fields)),complete=True)
    links = tuple(m.Link(w.request,w.session) for w in fields)
    if not obj.close(links,{w.request:code for w in fields},
                     {w.request:kind for w in fields},verified=True):
        raise AssertionError('history')
    return obj, initial


def prepare():
    obj = m.ReadPair((ALL,3),m.CONSUMER)
    if obj.begin(F,6,ORDER,complete=True)!=OPEN:
        raise AssertionError('early answer')
    return obj


class FirstObservation(unittest.TestCase):
    def test_only_previous_description(self):
        for kind,expected in [(False,(3,2,3,3)),(True,VALID),(None,(3,2,3,3))]:
            h,prev = first(kind)
            self.assertEqual(prev[0].alternatives(3,6,ORDER,trusted=True),(3,)*4)
            proof, = h.begin(8,(field(S),),complete=True)
            self.assertEqual(proof.alternatives(3,8,ORDER,trusted=True),expected)
            self.assertEqual(proof.alternatives(3,8,ORDER)[3],3)
            self.assertEqual(proof.alternatives(1,8,ORDER,trusted=True),(1,)*4)

    def test_current_neighbor_cannot_change_answer(self):
        neighbor = F._replace(request='peer')
        for fields,where in [((S,),0),((S,neighbor),0),((neighbor,S),1)]:
            h,_ = first()
            proof = h.begin(8,tuple(map(field,fields)),complete=True)[where]
            self.assertEqual(proof.alternatives(3,8,ORDER,trusted=True),VALID)

    def test_previous_neighbor_invalidates_evidence(self):
        h,_ = first(extra=(F._replace(request='peer'),))
        proof, = h.begin(8,(field(S),),complete=True)
        self.assertEqual(proof.alternatives(3,8,ORDER,trusted=True),(3,)*4)

    def test_previous_code_and_gap(self):
        for t,code,expected in [(8,404,(3,)*4),(6+LIMIT,200,(3,2,2,3)),
                                (7+LIMIT,200,(3,)*4)]:
            h,_ = first(code=code)
            proof, = h.begin(t,(field(S),),complete=True)
            self.assertEqual(proof.alternatives(3,t,ORDER,trusted=True),expected)

    def test_order_must_be_specific(self):
        h,_ = first()
        proof, = h.begin(8,(field(S),),complete=True)
        for key,v in [('line','b'),('first','x'),('second','b'),('scope',('line','job',2)),
                      ('consumer','other'),('services',(1,0)),('expires',8),('received',8)]:
            wrong = ORDER._replace(**{key:v})
            self.assertEqual(proof.alternatives(3,8,wrong,trusted=True),(3,2,2,3))


class PairPath(unittest.TestCase):
    def test_shortcut_once_only(self):
        o = prepare()
        self.assertTrue(o.close_first(F,7,200,True,verified=True))
        self.assertEqual(o.begin(S,8,ORDER,complete=True),VALID)
        self.assertEqual(o.begin(S,9,ORDER,complete=True),OPEN)

    def test_conflict_or_missing_history(self):
        self.assertEqual(prepare().begin(S,8,ORDER,complete=True),OPEN)
        for w,t,code,verified in [(F,7,403,True),(S,7,200,True),(F,5,200,True),
                                  (F,7,200,False)]:
            o = prepare()
            self.assertFalse(o.close_first(w,t,code,True,verified=verified))
            self.assertEqual(o.begin(S,8,ORDER,complete=True),OPEN)

    def test_lost_line_or_overlapping_requests(self):
        for w,t,complete in [(S,7,True),(S,8,False),(S,7+LIMIT,True),
                             (S._replace(version=2),8,True),(S._replace(request='first'),8,True),
                             (S._replace(service=0),8,True)]:
            o = prepare()
            o.close_first(F,7,200,True,verified=True)
            self.assertEqual(o.begin(w,t,ORDER,complete=complete),OPEN)
            self.assertEqual(o.begin(S,9,ORDER,complete=True),OPEN)

    def test_use_checks_again(self):
        def use(order=ORDER,now=10,received=9,current=True,values=VALID):
            return m.at_use(F,S,8,received,now,values,order,m.CONSUMER,current=current)
        self.assertEqual(use(),1)
        for result in [use(current=False),use(order=None),use(now=20),use(received=11),
                       use(order=ORDER._replace(received=8)),use(values=(3,2,2,True)),
                       use(order=ORDER._replace(scope=('line','job',2)))]:
            self.assertEqual(result,ALL)

    def test_deadlines_are_strict_and_separate(self):
        def test(at,use,orig=0):
            return b.elapsed([10]+[0]*5+[at,use],[12]+[0]*6+[22],orig,3,True)
        self.assertTrue(test(18,19)['both'])
        self.assertTrue(test(18,18)['lost_only_to_tie'])
        self.assertFalse(test(18,18)['both'])
        self.assertFalse(test(19,20)['whole'])
        self.assertTrue(test(19,20)['timely'])
        self.assertFalse(test(20,21,5)['timely'])
        self.assertTrue(test(20,21,5)['whole'])


class Results(unittest.TestCase):
    def test_identical_archive_projections(self):
        doc = m.c.read('sealed205')
        self.assertEqual(m.digest(m.HERE/'sealed205.json'),a.SEAL)
        self.assertEqual(len(doc['jobs']),96)
        for base,switch,description,order,missing,inverted in doc['jobs'].values():
            self.assertEqual(switch,description)
            self.assertEqual([base]*3,[order,missing,inverted])

    def test_negative_control(self):
        rows = a.local(m.c.read('live205'))
        self.assertEqual(rows,m.c.read('score205')['local'])
        self.assertEqual(rows['counts']['1/description']['excluded'],128)
        self.assertEqual(rows['counts']['1/commission']['timely_correct'],0)

    def test_predictions_and_comparisons(self):
        result = b.audit()
        self.assertEqual(result,m.c.read('score205b'))
        for metric,expected in [('replayed',[128]*3),('accepted',[0,126,128]),
                                ('timely',[0,23,23]),('whole',[0,1,23]),('both',[0,1,20]),
                                ('open_in_time',[1,52,123]),('issued_in_time',[0,32,115]),
                                ('collected_in_time',[0,3,115]),('sampled_in_time',[0,3,57])]:
            self.assertEqual([result['counts'][k+'/1'][metric] for k in m.NAMES[1:]],expected)

    def test_tampering(self):
        doc = m.c.read('live205b')
        for mode in ('timing','accepted','forecast','presence'):
            broken = deepcopy(doc)
            row = broken['records'][0][1][3][2][1]
            if mode=='timing':
                row[0][7] = row[0][6]-1
            if mode=='accepted':
                row[3] = 2
            if mode=='forecast':
                row[-1][2][-1] = 2
            if mode=='presence':
                row[4] = False
            with self.assertRaises(ValueError):
                b.audit_rows(broken)


if __name__=='__main__':
    unittest.main()
