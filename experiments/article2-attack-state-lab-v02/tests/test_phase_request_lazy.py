"""Byte-for-byte parity of all published masks on invented observation streams."""
from random import Random
import unittest
from unittest.mock import patch

from phase_request_history import ALL, LIMIT
import phase_request_lazy as lazy
from phase_request_omission import Observer as Full
from phase_request_recovery import Missing
from phase_request_resilient import Hint
from phase_request_series import Link
from phase_request_series_boundary import History
from test_phase_request_continuity import Parent, tables, Model, freq
from test_phase_request_omission import model
from test_phase_request_projected import item


OPEN = (ALL,)*3


class Parity(unittest.TestCase):
    def reset(self, original=None):
        self.ref = original if original is not None else model()
        backup = self.ref.backup
        self.fast = lazy.Observer(self.ref.model,backup.primary,backup.parent,self.ref.limits)

    def setUp(self):
        self.reset()

    def begin(self, t, calls, complete=True):
        prior = self.ref.begin(t,calls,complete=complete)
        result = self.fast.begin(t,calls,complete=complete)
        expected = tuple((v[0],v[2],v[3]) for v in prior)
        self.assertEqual(len(result),len(expected))
        self.assertTrue(all(len(row)==3 for row in result))
        self.assertEqual(b''.join(map(bytes,result)),b''.join(map(bytes,expected)))
        self.assertEqual(self.fast.valid,self.ref.valid)
        self.assertEqual(self.fast.last,self.ref.last)
        if self.fast.valid:
            self.assertEqual(self.fast.last,t)
        return result

    def close(self, links, valid=True):
        self.assertEqual(self.ref.finish(links),valid)
        self.assertEqual(self.fast.finish(links),valid)
        self.assertEqual(self.fast.valid,self.ref.valid)
        self.assertFalse(self.fast.wire or self.fast.readings)
        for name in ('closed_groups','gap_counts','range_paths','hidden','counts','recent'):
            self.assertEqual(getattr(self.fast,name),getattr(self.ref,name),name)

    def prefix(self, base=0):
        for i in (0,1):
            self.begin(base+i,(Hint(str(i),'a','GET',1+i),))
            self.close((Link(str(i),'a'),))

    def test_partial_and_full_current_item_with_distinct_decisions(self):
        for host,expected in ((1,OPEN),(2,(ALL,2,ALL)),(3,(ALL,2,2))):
            for call in (item(2,host,method='POST'),
                         *(Hint('2','a','POST',host,r) for r in (None,False,True))):
                self.reset()
                self.prefix()
                self.assertEqual(self.begin(2,(call,)),(expected,))
                self.assertFalse(self.fast.readings)
                self.close((Link('2','b'),))
                self.assertEqual(set(self.fast.range_paths),{'b'})

    def test_clean_and_short_history_do_not_evaluate_range(self):
        with patch.object(lazy,'forecast',side_effect=AssertionError('unexpected range')):
            for t in range(10):
                self.begin(t,(item(t,t%2+1,method='POST' if t%2 else 'GET'),))
                self.close((Link(str(t),'a'),))
            self.reset()
            self.begin(0,(Hint('0','a','GET',1),))
            self.close((Link('0','a'),))
            self.assertEqual(self.begin(1,(item(1,2,method='POST'),)),(OPEN,))
            self.close((Link('1','a'),))

    def test_tick_boundaries_after_same_method_and_clock_shift(self):
        path = History().append(item(0)).append(item(1,2))
        table = {h.inputs()[1][0]:freq(0,10) for h in (path,path.append(item(2,3)))}
        parent = Parent([{},table,{}],[500000]*3)
        for start in (0,10**18):
            for gap,expected in ((9,(ALL,2,2)),(10,OPEN),(LIMIT+1,OPEN),(LIMIT+2,(ALL,2,2))):
                self.reset(Full(tables()[0],Model(parent,{},500000),parent,(10,)*5))
                self.prefix(start)
                self.assertEqual(self.begin(start+gap,(item(2,3),)),(expected,))
                self.close((Link('2','a'),))

    def test_same_tick_rekey_chain_and_missing_request_isolation(self):
        self.prefix()
        calls = (Hint('x','a','POST',3),item('y',3,key='b'),Missing('z','other'))
        out = self.begin(2,calls)
        self.assertEqual(out,((ALL,2,2),OPEN,OPEN))
        self.close((Link('z','lost'),Link('y','c'),Link('x','b')))
        self.assertIsNone(self.fast.range_paths['lost'])
        self.assertEqual(set(self.fast.closed_groups),{'c'})
        self.begin(3,(Hint('next','lost','GET',3),item('current',key='c')))
        self.close((Link('next','new'),Link('current','d')))
        self.assertIsNone(self.fast.range_paths['new'])
        self.assertEqual(set(self.fast.closed_groups),{'d'})

    def test_fully_lost_current_observation_cannot_fill(self):
        self.prefix()
        self.assertEqual(self.begin(2,(Missing('m','a'),)),(OPEN,))
        self.close((Link('m','a'),))
        self.assertFalse(self.fast.gap_counts or self.fast.closed_groups)
        self.assertEqual(self.begin(3,(Hint('3','a','POST',3),)),(OPEN,))
        self.close((Link('3','b'),))

    def test_replay_mixed_histories_and_tied_callbacks(self):
        rng = Random(179)
        keys = ['a','b','c']
        for t in range(48):
            calls,links = [],[]
            for side,key in enumerate(keys):
                width = 2 if t%6==side else 1
                if width==1 and t%5==side:
                    keys[side] = f'new-{t}-{side}'
                for j in range(width):
                    req = f'{side}-{t}-{j}'
                    host = rng.randrange(1,5)
                    method = rng.choice(('GET','POST'))
                    if t==21 and side==1:
                        call = Missing(req,key)
                    elif rng.random() < .4:
                        call = Hint(req,key,method,host,rng.choice((None,False,True)))
                    else:
                        call = item(req,host,rng.randrange(4),method,key)
                    calls.append(call)
                    links.append(Link(req,keys[side]))
            rng.shuffle(calls)
            rng.shuffle(links)
            self.begin(t*3,tuple(calls))
            self.close(tuple(links))

    def test_bad_input_and_unclosed_group_clear_lazy_state(self):
        for t,calls,complete in ((1,(item(2),),True),(0,(item(2),),True),
                                 (2,(item(2),),False),(2,(item(2),item(2)),True),
                                 (2,(Hint('2','a','POST',2,1),),True),
                                 (2,(object(),),True),(2,(),True),(2,None,True)):
            self.reset()
            self.prefix()
            self.assertTrue(all(v==OPEN for v in self.begin(t,calls,complete)))
            self.assertFalse(self.fast.valid or self.fast.wire or self.fast.closed_groups)
        self.reset()
        self.prefix()
        self.begin(2,(item(2,3,method='POST'),))
        self.assertEqual(self.begin(3,(item(3),)),(OPEN,))
        self.assertFalse(self.fast.valid or self.fast.wire)
        self.close((Link('2','a'),),valid=False)

    def test_invalid_closure_cannot_commit_cached_calls(self):
        for bad in ((),(Link('wrong','a'),),(Link('2',''),),(Link('2','a'),Link('2','b'))):
            self.reset()
            self.prefix()
            self.assertEqual(self.begin(2,(Hint('2','a','POST',3),)),((ALL,2,2),))
            self.close(bad,valid=False)
            self.assertFalse(self.fast.valid or self.fast.gap_counts or self.fast.closed_groups)
            self.assertEqual(self.begin(3,(item(3),)),(OPEN,))


if __name__ == '__main__':
    unittest.main()
