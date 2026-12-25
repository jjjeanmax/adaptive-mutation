"""Synthetic, local tests for the task boundary around the existing 143C path."""
from itertools import product
from time import perf_counter_ns
import unittest
from unittest.mock import patch

import phase_request_tasks as t
from phase_request_checked import receive
from phase_request_ready import PreparedObserver
from phase_request_switch import Switches


def fixture():
    # A previous success selects q5, a previous failure q2. Neither the task
    # key nor the current completion is a feature of this artificial table.
    by_tail = {}
    for length in (1, 2):
        for tail in product(range(4), repeat=length):
            counts = (0,0,15,0,0,0) if tail[-1] % 2 else (0,0,0,0,0,15)
            for verb in (0, 1):
                by_tail[verb,tail] = counts
    return ([{},by_tail,{},{},{},{}],540000), {}


def call(name, task='a', *, session='s', version=1, before='line', service=1, obj=7):
    return t.Call(t.Scope(session,task,version),t.Query(name,before,obj,'GET'),service)


def proof(c):
    return t.Assignment(c,0,10_000)


def done(c,status=200,*,observed=True,after=None,witness=None):
    return t.Completion(c.query,after or c.query.before,status,observed),witness


def begin(state,tick,*calls):
    return state.begin(tick,calls,[proof(c) for c in reversed(calls)])


class TaskTests(unittest.TestCase):
    def setUp(self):
        self.state = t.Tasks(*fixture())

    def test_interleaved_equivalent_to_independent_143c_histories(self):
        # All three tasks reuse the same before key, method, and resource.
        # B receives a failure, C switches services, A does neither.
        independent = {}
        for tick in range(1,8):
            calls = [call(f'{tick}a'),call(f'{tick}b','b'),
                     call(f'{tick}c',session='other',service=1 if tick==1 else 2)]
            if tick%2:
                calls.reverse()
            got = begin(self.state,tick,*calls)
            self.assertEqual(len(got),3)
            records = []
            seen = {}
            for c,answer in zip(calls,got,strict=True):
                if c.scope not in independent:
                    independent[c.scope] = Switches(PreparedObserver(*fixture()))
                state = independent[c.scope]
                start = perf_counter_ns()
                q = c.query
                reference = receive(state,state.version,tick,q,t.Query(*q),start,True,
                                    state.owner,t.Query(*q),start,True,c.service,c.service)
                self.assertTrue(answer.bound)
                self.assertEqual(answer.mask,reference)
                seen[q.request[-1]] = answer.mask
                record = done(c,503 if c.scope.task=='b' else 200)
                self.assertTrue(state.finish(tick,(record,),complete=True))
                records.append(record)
            if tick==1:
                self.assertEqual(set(seen.values()),{t.ALL})
            else:
                self.assertEqual(seen,dict(a=32,b=4,c=35 if tick<=5 else 32))
            self.assertTrue(self.state.finish(records[::-1],complete=True))

    def test_group_does_not_observe_its_own_results(self):
        a,b = call('a'),call('b')
        decisions = begin(self.state,1,a,b)
        self.assertEqual([x.mask for x in decisions],[t.ALL,t.ALL])
        self.assertTrue(self.state.finish([done(b,503),done(a)],complete=True))
        # Registration order, even though completions arrived in reverse order.
        self.assertEqual(begin(self.state,2,call('next'))[0].mask,4)
        self.assertEqual([x.mask for x in decisions],[t.ALL,t.ALL])

    def test_missing_assignment_retires_only_affected_task_until_new_version(self):
        a,b = call('a1'),call('b1','b')
        first = self.state.begin(1,[a,b],[proof(b)])
        self.assertEqual(first[0],t.Decision())
        self.assertTrue(first[1].bound)
        self.state.finish([done(a),done(b)],complete=True)
        for tick,version,expected in ((2,1,None),(3,2,t.ALL),(4,2,32),
                                      (5,1,None),(6,2,32)):
            a,b = call(f'a{tick}',version=version),call(f'b{tick}','b')
            x,y = begin(self.state,tick,a,b)
            self.assertEqual((x.bound,x.mask),(expected is not None,expected or t.ALL))
            self.assertEqual((y.bound,y.mask),(True,32))
            self.state.finish([done(a),done(b)],complete=True)

    def test_assignment_mismatch_no_credit_for_neighbour(self):
        a,b = call('r1'),call('r2','b')
        for change in (dict(task='b'),dict(session='elsewhere'),dict(version=2),
                       dict(before='elsewhere'),dict(obj=8),dict(service=2)):
            state = t.Tasks(*fixture())
            wrong = proof(call('r1',**change))
            p,q = state.begin(1,[a,b],[proof(b),wrong])
            self.assertEqual(p,t.Decision())
            self.assertTrue(q.bound)
            state.finish([done(b)],complete=True)
            p,q = begin(state,2,call('r3'),call('r4','b'))
            self.assertFalse(p.bound)
            self.assertEqual((q.mask,q.bound),(32,True))

    def test_duplicate_proof_and_partial_assignment_retire_entire_scope(self):
        a,b,c = call('a'),call('b'),call('c','other')
        for proofs in ([proof(a),proof(c)],[proof(a),proof(b),proof(b),proof(c)]):
            for group in ([a,b,c],[b,a,c]):
                state = t.Tasks(*fixture())
                x,y,z = state.begin(1,group,proofs)
                self.assertEqual((x,y),(t.Decision(),t.Decision()))
                self.assertTrue(z.bound)

    def test_ambiguous_simultaneous_versions(self):
        a,b,c = call('a'),call('b',version=2),call('c','b')
        x,y,z = begin(self.state,1,a,b,c)
        self.assertFalse(x.bound or y.bound)
        self.assertTrue(z.bound)
        self.state.finish([done(c)],complete=True)
        self.assertFalse(begin(self.state,2,call('d',version=2))[0].bound)
        self.state.finish([],complete=True)
        self.assertTrue(begin(self.state,3,call('e',version=3))[0].bound)

    def test_strict_assignment_clock_bounds(self):
        c = call('a')
        for u in (0,2):
            for left,right in product((-1,0,1),repeat=2):
                state = t.Tasks(*fixture(),uncertainty_ns=u)
                evidence = t.Assignment(c,100-2*u-left,100+2*u+right)
                (result,) = state.begin(100,[c],[evidence])
                self.assertEqual(result.bound,left>0 and right>0)
        for received,expires in ((-1,200),(False,200),(0,200.0),(101,200),(0,99)):
            state = t.Tasks(*fixture())
            (result,) = state.begin(100,[c],[t.Assignment(c,received,expires)])
            self.assertFalse(result.bound)
        for u in (-1,True,0.5):
            with self.assertRaises(ValueError):
                t.Tasks(*fixture(),uncertainty_ns=u)

    def test_expiry_during_group_suppresses_prepared_answer(self):
        a = call('a')
        begin(self.state,1,a)
        self.assertTrue(self.state.finish([done(a)],complete=True))
        start = perf_counter_ns()
        with patch.object(t,'perf_counter_ns',side_effect=[start,start+t.LIMIT]):
            (answer,) = begin(self.state,2,call('next'))
        self.assertEqual(answer.mask,t.ALL)
        self.assertEqual(answer.reason,'expired')

    def test_missing_completion_or_wrong_query_is_local(self):
        a,b = call('a'),call('b','b')
        future = t.Witness(a.query,'line',2,'flow',True)
        other = t.Witness(b.query,'line',1,'flow',True)
        for partial in ([],[done(call('a',obj=2))],[done(a,witness=future)],
                        [done(a,witness=other)]):
            state = t.Tasks(*fixture())
            begin(state,1,a,b)
            self.assertFalse(state.finish(partial+[done(b)],complete=True))
            x,y = begin(state,2,call('a2'),call('b2','b'))
            self.assertEqual((x.mask,x.bound),(t.ALL,False))
            self.assertEqual((y.mask,y.bound),(32,True))

    def test_missing_status_is_not_missing_call(self):
        a,b = call('a'),call('b','b')
        begin(self.state,1,a,b)
        known = t.Witness(b.query,'line',1,'flow',True)
        self.assertTrue(self.state.finish([done(a,503,observed=False),
                                          done(b,503,observed=False,witness=known)],complete=True))
        first,last = begin(self.state,2,call('a2'),call('b2','b'))
        self.assertEqual((first.mask,first.bound),(t.ALL,True))
        self.assertEqual((last.mask,last.bound),(32,True))

    def test_retired_line_invalidates_prior_candidate_in_same_group(self):
        a,b = call('a1'),call('b1','b')
        begin(self.state,1,a,b)
        self.assertTrue(self.state.finish([done(a,after='new'),done(b)],complete=True))
        current = call('a2',before='new')
        stale = call('a3')
        neighbour = call('b2','b')
        replies = begin(self.state,2,current,neighbour,stale)
        for answer in (replies[0],replies[2]):
            self.assertEqual((answer.mask,answer.bound),(t.ALL,False))
        self.assertEqual((replies[1].mask,replies[1].bound),(32,True))
        self.state.finish([done(current),done(neighbour),done(stale)],complete=True)
        x,y = begin(self.state,3,call('a4',before='new'),call('b3','b'))
        self.assertFalse(x.bound)
        self.assertEqual((y.mask,y.bound),(32,True))

    def test_failed_assignment_does_not_make_request_reusable(self):
        a = call('a')
        self.assertFalse(self.state.begin(1,[a],[])[0].bound)
        self.state.finish([],complete=True)
        self.assertFalse(begin(self.state,2,call('a',version=2))[0].bound)
        self.assertFalse(self.state.valid)

    def test_request_consumed_once_even_across_versions(self):
        a = call('a')
        for later in (a,call('a',task='b'),call('a',version=2)):
            state = t.Tasks(*fixture())
            begin(state,1,a)
            self.assertTrue(state.finish([done(a)],complete=True))
            self.assertFalse(begin(state,2,later)[0].bound)
            self.assertFalse(state.valid)
        self.assertFalse(any(x.bound for x in begin(self.state,1,a,a)))

    def test_invalid_or_incomplete_group_stops_observer(self):
        a,b = call('a'),call('b')
        for results,complete in (([done(a)],False),([done(a),done(a)],True),([done(b)],True)):
            state = t.Tasks(*fixture())
            begin(state,1,a)
            self.assertFalse(state.finish(results,complete=complete))
            self.assertFalse(begin(state,2,b)[0].bound)
        self.assertFalse(self.state.begin(1,[a],[proof(b)])[0].bound)

    def test_sequencing_and_duplicate_finish(self):
        a,b = call('a'),call('b')
        for tick in (1,2):
            state = t.Tasks(*fixture())
            begin(state,1,a)
            if tick==1:
                self.assertTrue(state.finish([done(a)],complete=True))
            self.assertFalse(begin(state,tick,b)[0].bound)
            self.assertFalse(state.valid)
        begin(self.state,1,a)
        self.assertTrue(self.state.finish([done(a)],complete=True))
        self.assertFalse(self.state.finish([done(a)],complete=True))
        self.assertFalse(begin(self.state,2,b)[0].bound)

    def test_strict_call_schema(self):
        for changes in (dict(session=' '),dict(task=None),dict(version=True),dict(version=0),
                        dict(service=False),dict(obj=-1),dict(before='')):
            c = call('a',**changes)
            state = t.Tasks(*fixture())
            self.assertFalse(begin(state,1,c)[0].bound)
            self.assertFalse(state.valid)


if __name__ == '__main__':
    unittest.main()
