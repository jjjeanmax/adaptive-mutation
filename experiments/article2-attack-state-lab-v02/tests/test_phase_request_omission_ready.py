"""Compiled vs direct omission tests on invented, independently closed streams."""
from random import Random
import unittest
from unittest.mock import patch

from phase_request_history import ALL, LIMIT
from phase_request_lazy import Observer as Lazy
import phase_request_omission_ready as ready
from phase_request_recovery import Missing
from phase_request_resilient import Hint
from phase_request_series import Link
from phase_request_series_boundary import History
from test_phase_request_continuity import Parent, tables, Model, freq
from test_phase_request_omission import model, item


OPEN = (ALL,)*3


def trained(split=False):
    """Cover single runs of all supported sizes, optionally separate repeats."""
    base,detail = {},{}
    for method in (0,1):
        for size in range(2,5):
            for count in range(2,size+1):
                for hosts in range(2,count+1):
                    k = (((method,size,count,hosts),),())
                    base[k] = (0,10,10,0,0,0) if split else freq(0,10)
                    if split:
                        detail[k,False] = freq(0,10)
                        detail[k,True] = (0,0,10,0,0,0)
    # GET, POST, GET can have a longer age after deleting the middle group.
    pair = History().append(item(0,2,method='POST')).append(item(1,4))
    parent = Parent([base,{pair.inputs()[1][0]:freq(0,10)},{}],[500000]*3)
    return tables()[0],Model(parent,detail,500000),parent,(10,)*5


class Compiled(unittest.TestCase):
    def reset(self, args=None):
        if args is None:
            ref = model()
            args = ref.model,ref.backup.primary,ref.backup.parent,ref.limits
        self.direct = Lazy(*args)
        self.fast = ready.Observer(*args)

    def setUp(self):
        self.reset()

    def compare(self,t,calls,complete=True):
        expected = self.direct.begin(t,calls,complete=complete)
        result = self.fast.begin(t,calls,complete=complete)
        self.assertEqual(result,expected,(t,calls))
        self.assertEqual(self.direct.valid,self.fast.valid)
        self.assertEqual(self.direct.last,self.fast.last)
        return result

    def close(self,links,ok=True):
        self.assertEqual(self.direct.finish(links),ok)
        self.assertEqual(self.fast.finish(links),ok)
        self.assertEqual(self.fast.valid,self.direct.valid)
        for key in ('range_paths','closed_groups','gap_counts','counts','hidden'):
            self.assertEqual(getattr(self.fast,key),getattr(self.direct,key),key)
        self.assertEqual(self.fast.checks.keys(),self.fast.range_paths.keys())

    def hide(self,t,host,method='GET',before='a',after='a'):
        self.compare(t,(Hint(str(t),before,method,host),))
        self.close((Link(str(t),after),))

    def test_published_answers_for_partial_objects_and_full_loss(self):
        for host,expected in ((1,OPEN),(2,(ALL,2,ALL)),(3,(ALL,2,2))):
            for call in (item(2,host,method='POST'),
                         *(Hint('2','a','POST',host,r) for r in (False,True,None))):
                self.reset()
                self.hide(0,1)
                self.hide(1,2)
                self.assertIsNotNone(self.fast.checks['a'])
                with patch.object(ready,'forecast',side_effect=AssertionError('recompiled')), \
                     patch.object(Lazy,'_estimate',side_effect_on_fast(self.direct)):
                    self.assertEqual(self.compare(2,(call,)),(expected,))
                self.close((Link('2','b'),))
                self.assertEqual(self.compare(3,(Missing('3','b'),)),(OPEN,))
                self.close((Link('3','c'),))
                self.assertIsNone(self.fast.checks['c'])
                self.hide(4,3,before='c',after='d')
                self.assertIsNone(self.fast.checks['d'])

    def test_each_counterfactual_span_has_its_own_inclusive_limits(self):
        for start in (0,10**18):
            for dt,expected in ((9,(ALL,2,2)),(10,(ALL,2,ALL)),(11,(ALL,2,ALL)),
                                (12,OPEN),(LIMIT+2,OPEN),(LIMIT+3,(ALL,2,2))):
                self.reset(trained())
                for i,m in enumerate(('GET','POST','GET')):
                    self.hide(start+i,i+1,m)
                self.assertIsNotNone(self.fast.checks['a'])
                self.assertEqual(self.compare(start+dt,(item('q',4),)),(expected,))
                self.close((Link('q','a'),))

    def test_saturated_object_classes_and_uncertain_recurrence(self):
        # Even with four distinct hosts and a full run, known objects outside
        # all three retained tails stay different from a fresh or hidden one.
        for value,expected in ((5,(ALL,4,4)),(6,(ALL,4,ALL)),(9,(ALL,2,2)),(None,OPEN)):
            self.reset(trained(split=True))
            for t in range(4):
                self.hide(t,t+1)
            for i,obj in enumerate((0,2,3,4,5,6,7),4):
                self.compare(i,(item(i,5,obj),))
                self.close((Link(str(i),'a'),))
            row = self.fast.checks['a'][5]
            self.assertIn(-1,row)
            self.assertNotIn(5,row)
            self.assertIn(6,row)
            self.assertIsNone(row['hidden'][0])
            call = Hint('q','a','GET',5) if value is None else item('q',5,value)
            self.assertEqual(self.compare(LIMIT+11,(call,)),(expected,))
            self.close((Link('q','a'),))

    def test_incomplete_agreement_of_tied_paths_keeps_all_phases(self):
        for reverse in (True,False):
            self.reset(trained())
            self.hide(0,1)
            competing = (Hint('x','a','GET',2),Hint('y','a','POST',3))
            self.compare(1,competing[::-1] if reverse else competing)
            self.close((Link('x','a'),Link('y','a')))
            self.assertEqual(len(self.fast.range_paths['a']),2)
            self.assertIsNone(self.fast.checks['a'][None][None][1])
            self.assertEqual(self.compare(2,(item('q',4,method='POST'),)),(OPEN,))
            self.close((Link('q','a'),))

    def test_unrelated_group_never_retimes_a_retained_schedule(self):
        self.reset(trained())
        self.hide(0,1)
        self.hide(1,2)
        table = self.fast.checks['a']
        self.assertIsNotNone(table)
        self.hide(9,1,before='other',after='new')
        self.assertIs(self.fast.checks['a'],table)
        self.assertEqual(self.compare(10,(item('query',3),)),(OPEN,))
        self.close((Link('query','a'),))

    def test_tied_rotations_with_independent_namespace(self):
        self.hide(0,1)
        self.hide(1,2)
        calls = (Hint('x','a','POST',3),item('y',3,key='b'),
                 Hint('z','c','GET',1),Hint('extra','c','POST',2),
                 Missing('lost','other'))
        out = self.compare(2,calls)
        self.assertEqual(out,((ALL,2,2),OPEN,OPEN,OPEN,OPEN))
        self.close((Link('lost','missing'),Link('y','c'),Link('x','b'),
                    Link('z','c'),Link('extra','c')))
        self.assertIsNotNone(self.fast.checks['c'])
        self.assertIsNone(self.fast.checks['missing'])
        self.compare(3,(Hint('r','c','GET',3,True),Hint('s','missing','POST',2)))
        self.close((Link('r','d'),Link('s','e')))
        self.assertIsNone(self.fast.checks['e'])
        self.assertIsNotNone(self.fast.checks['d'])

    def test_over_budget_classes_and_pair_budget_use_direct_answers(self):
        for limit in ('MAX_CELLS','MAX_PAIRS'):
            self.reset()
            with patch.object(ready,limit,0):
                self.hide(0,1)
                self.compare(1,(item(1,2),))
                self.close((Link('1','a'),))
                self.assertIsNone(self.fast.checks['a'])
                self.assertEqual(self.compare(2,(item(2,3,method='POST'),)),((ALL,2,2),))
            self.close((Link('2','b'),))
            self.assertIsNotNone(self.fast.checks['b'])
        # Real limits just below/above the budget, without creating a huge trace.
        self.assertIsNone(ready.partition((),(),{(1,j):1 for j in range(ready.MAX_PAIRS+1)},{}))
        hosts = {h:1 for h in range(ready.MAX_CELLS//2-1)}
        self.assertIsNotNone(ready.partition((),(),{},hosts))
        hosts[len(hosts)] = 1
        self.assertIsNone(ready.partition((),(),{},hosts))

    def test_random_closed_groups_including_ties_and_rekeys(self):
        rng = Random(17909)
        for split in (False,True):
            self.reset(trained(split))
            names = ['a','b','c']
            tick = 0
            compiled = 0
            for i in range(48):
                tick += rng.choice((1,2,5,9,10,LIMIT,LIMIT+1))
                calls,links = [],[]
                for side,name in enumerate(names):
                    width = 2 if i%7==side else 1
                    if i%6==side:
                        names[side] = f'{side}-{i}'
                    for j in range(width):
                        req = f'{i}-{side}-{j}'
                        h = rng.randrange(1,6)
                        m = rng.choice(('GET','POST'))
                        if side==1 and i==26:
                            call = Missing(req,name)
                        elif rng.random()<.45 or i==0:
                            call = Hint(req,name,m,h,rng.choice((None,False,True)))
                        else:
                            call = item(req,h,rng.randrange(7),m,name)
                        calls.append(call)
                        links.append(Link(req,name if j else names[side]))
                rng.shuffle(calls)
                rng.shuffle(links)
                self.compare(tick,tuple(calls))
                self.close(tuple(links))
                compiled += sum(v is not None for v in self.fast.checks.values())
            self.assertGreater(compiled,48)

    def test_invalid_inputs_and_bad_links_clear_all_schedules(self):
        for t,call,complete in ((1,item(2),True),(2,item(2),False),
                                (2,Hint('2','a','GET',1,1),True),
                                (2,Missing('0','a'),True),(2,item(2,1,-1),True)):
            self.reset()
            self.hide(0,1)
            self.hide(1,2)
            self.assertEqual(self.compare(t,(call,),complete),(OPEN,))
            self.assertFalse(self.fast.valid or self.fast.checks or self.fast.wire)
        self.reset()
        self.hide(0,1)
        self.hide(1,2)
        self.compare(2,(item(2,3,method='POST'),))
        self.close((Link('wrong','a'),),False)
        self.assertFalse(self.fast.valid or self.fast.checks or self.fast.wire)
        self.assertEqual(self.compare(3,(item(3),)),(OPEN,))


def side_effect_on_fast(direct):
    original = Lazy._estimate

    def guarded(self,item):
        if self is not direct:
            raise AssertionError('unexpected fallback')
        return original(self,item)

    return guarded


if __name__ == '__main__':
    unittest.main()
