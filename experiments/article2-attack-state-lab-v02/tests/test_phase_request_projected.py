"""Only closed server history may inform an incomplete request."""
from random import Random
import unittest

from phase_request_history import ALL
from phase_request_continuity import Forecast
from phase_request_projected import Observer, Partial, Decision, project, singleton
from phase_request_recovery import Missing
from phase_request_series import Link
from phase_request_schedule import Observer as Baseline
from test_phase_request_continuity import tables
from test_phase_request_recurrence import item


def create(kind=Observer):
    return kind(*tables(),(10,)*5)


def entry(bit,span=()):
    return bit, Forecast(bit,bit,bit), Forecast(bit,bit,bit|1), span


class Projection(unittest.TestCase):
    def test_all_object_classes_and_new_host(self):
        row = {7:(entry(2),entry(4)),None:(entry(2),entry(1)),-1:(entry(8),entry(1))}
        table = {3:row,None:{None:(entry(16),entry(32))}}
        self.assertEqual(project(table,9,'GET',3),10)
        self.assertEqual(project(table,9,'GET'),26)
        self.assertEqual(project(table,9,None,3),15)
        self.assertEqual(project(table,9,'POST',8),32)
        self.assertEqual(project(table,9),63)
        self.assertEqual(singleton(10),ALL)
        self.assertEqual(singleton(16),16)

    def test_time_and_unprepared(self):
        tab = {None:{None:(entry(2,((4,7),(9,9))),entry(4))}}
        self.assertEqual([project(tab,t,'GET') for t in (3,4,7,8,9,10)],[2,3,3,2,3,2])
        for table in (None,{}):
            self.assertEqual(project(table,1,'POST',1),ALL)
        self.assertEqual(project(tab,3,'PATCH',1),ALL)
        self.assertEqual(project(tab,3,'GET',True),ALL)

    def test_partial_never_votes(self):
        o = create()
        o.begin(1,(item(0),),complete=True)
        self.assertTrue(o.finish((Link('0','a'),)))
        o.ready['a'] = {None:{None:(entry(2),entry(4))}}
        self.assertEqual(o.begin(2,(Partial('x','a','GET',99),),complete=True),
                         (Decision(63,2,2),))
        self.assertTrue(o.finish((Link('x','b'),)))
        self.assertTrue(all(v.votes[-1]==63 and v.end==1 for v in o.recent['b']))
        self.assertNotIn('a',o.ready)
        self.assertEqual(o.begin(3,(Partial('y','a'),),complete=True),(Decision(),))
        self.assertFalse(o.valid)

    def test_bad_evidence_invalidates_whole_group(self):
        for bad in (Partial('u','a',False),Partial('u','a','GET',-1),
                    Partial('u','a','GET',False),Partial('u','a','get'),
                    Partial('r','a'),Partial('','k'),Partial('y',' ')):
            o = create()
            self.assertEqual(o.begin(0,(item('r'),bad),complete=True),(Decision(),)*2)
            self.assertFalse(o.valid)

    def test_mixed_groups_match_missing_history(self):
        rng = Random(176)
        o,b = create(),create(Baseline)
        for t in range(75):
            calls,plain,links = [],[],[]
            for side in ('a','b'):
                for j in range(1+int(t%7==0)):
                    k = f'{side}{t}_{j}'
                    v = item(k,rng.randrange(4),rng.randrange(10),rng.choice(('GET','POST')),side)
                    if rng.random()<.35:
                        calls.append(Partial(k,side,rng.choice(('GET','POST',None)),rng.choice((0,None))))
                        plain.append(Missing(k,side))
                    else:
                        calls.append(v)
                        plain.append(v)
                    links.append(Link(k,side))
            result = o.begin(t,tuple(calls),complete=True)
            reference = b.begin(t,tuple(plain),complete=True)
            self.assertEqual([v.base for v in result],[v.chosen for v in reference])
            for obs in (o,b):
                self.assertTrue(obs.finish(tuple(reversed(links))))
            for key in ('ready','recent','paths','windows','counts'):
                self.assertEqual(getattr(o,key),getattr(b,key))

    def test_unavailable_group_produces_answers(self):
        for calls in ((Partial('x','a'),),(item(1),item(2)),None):
            o = create()
            results = o.begin(1,calls,complete=False)
            self.assertEqual(results,(Decision(),)*(len(calls) if calls else 1))
            self.assertFalse(o.valid)
