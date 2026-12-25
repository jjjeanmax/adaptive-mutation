"""Synthetic controls for same-tick corroboration of passive task histories."""
from itertools import product
import unittest

from phase_request_deferred import DeferredTasks
from phase_request_tasks import ALL, Assignment, Decision, Tasks

if __package__:
    from .test_phase_request_tasks import begin, call, done, fixture, proof
else:
    from test_phase_request_tasks import begin, call, done, fixture, proof


def simultaneous(c,tick=20):
    return Assignment(c,tick,10_000)


class DeferredTests(unittest.TestCase):
    def warm(self,*,uncertainty_ns=0):
        state = DeferredTasks(*fixture(),uncertainty_ns=uncertainty_ns)
        a,b = call('a1'),call('b1','b')
        self.assertTrue(all(x.bound for x in begin(state,10,a,b)))
        self.assertTrue(state.finish([done(a),done(b,503)],complete=True))
        return state

    def test_equal_tick_only_changes_later_decisions(self):
        state = self.warm()
        a,b = call('a2'),call('b2','b')
        original = state.begin(20,[a,b],[proof(b)])
        expected = (Decision(ALL,False,'pending'),Decision(4,True,'verified'))
        self.assertEqual(original,expected)
        self.assertTrue(state.finish([done(b),done(a,503)],complete=True,
                                     corroborations=[simultaneous(a)]))
        later = begin(state,21,call('a3'),call('b3','b'))
        self.assertEqual([(x.mask,x.bound) for x in later],[(4,True),(32,True)])
        self.assertEqual(original,expected)

    def test_one_missing_proof_withholds_whole_task_group_only(self):
        a,b,c = call('a2'),call('b2','b'),call('a3')
        for missing in (a,c):
            state = self.warm()
            got = state.begin(20,[a,b,c],[proof(x) for x in (a,b,c) if x!=missing])
            self.assertEqual([(x.bound,x.mask) for x in got],[(False,ALL),(True,4),(False,ALL)])
            records = [done(c,503),done(b),done(a)]
            self.assertTrue(state.finish(records,complete=True,corroborations=[simultaneous(missing)]))
            following = begin(state,21,call('a4'),call('b3','b'))
            self.assertEqual([x.mask for x in following],[4,32])
            self.assertFalse(got[0].bound or got[2].bound)

    def test_missing_duplicate_future_earlier_expired_or_mismatched_corroboration(self):
        a,b = call('a2'),call('b2','b')
        good = simultaneous(a)
        cases = [[],[good,good],[good._replace(received=19)],[good._replace(received=21)],
                 [good._replace(received=20.0)],[good._replace(expires=20)],
                 [good._replace(expires=True)]]
        for edit in (dict(session='elsewhere'),dict(task='b'),dict(version=2),
                     dict(service=7),dict(before='other'),dict(obj=9)):
            cases.append([simultaneous(call('a2',**edit))])
        for records in cases:
            with self.subTest(records=records):
                state = self.warm()
                old,neighbour = state.begin(20,[a,b],[proof(b)])
                self.assertEqual((old.mask,old.bound,neighbour.mask),(ALL,False,4))
                self.assertFalse(state.finish([done(a),done(b)],complete=True,corroborations=records))
                self.assertTrue(state.valid)
                a3,b3 = call('a3'),call('b3','b')
                bad,good_neighbour = begin(state,21,a3,b3)
                self.assertEqual((bad.bound,bad.mask,good_neighbour.mask),(False,ALL,32))
                state.finish([done(b3),done(a3)],complete=True)
                new = call('a4',version=2)
                self.assertEqual(begin(state,22,new)[0],Decision(ALL,True,'verified'))
                self.assertTrue(state.finish([done(new,503)],complete=True))
                self.assertEqual(begin(state,23,call('a5',version=2))[0].mask,4)

    def test_simultaneous_versions_cannot_borrow_each_others_evidence(self):
        state = self.warm()
        old,new,b = call('a2'),call('a3',version=2),call('b2','b')
        replies = state.begin(20,[old,new,b],[proof(b)])
        self.assertEqual([x.bound for x in replies],[False,False,True])
        state.finish([done(old),done(new),done(b)],complete=True,
                     corroborations=[simultaneous(new),simultaneous(old)])
        x,y = begin(state,21,call('a4',version=2),call('b3','b'))
        self.assertFalse(x.bound)
        self.assertEqual(y.mask,32)

    def test_corroboration_cannot_restore_an_old_version(self):
        state = self.warm()
        newer = call('new',version=2)
        self.assertTrue(begin(state,15,newer)[0].bound)
        self.assertTrue(state.finish([done(newer,503)],complete=True))
        old = call('old')
        self.assertFalse(state.begin(20,[old],[])[0].bound)
        state.finish([done(old)],complete=True,corroborations=[simultaneous(old)])
        later = call('later',version=2)
        self.assertEqual(begin(state,21,later)[0],Decision(4,True,'verified'))

    def test_two_clock_errors_require_strict_gap(self):
        for u in (1,2):
            for gap in (1,2*u,2*u+1):
                state = self.warm(uncertainty_ns=u)
                a = call('a2')
                self.assertFalse(state.begin(20,[a],[])[0].bound)
                self.assertTrue(state.finish([done(a,503)],complete=True,
                                             corroborations=[simultaneous(a)]))
                a3,b3 = call('a3'),call('b3','b')
                x,y = begin(state,20+gap,a3,b3)
                ready = gap>2*u
                self.assertEqual((x.bound,x.mask),(ready,4 if ready else ALL))
                self.assertEqual((y.bound,y.mask),(True,4))
                self.assertTrue(state.finish([done(a3),done(b3)],complete=True))
                self.assertEqual(begin(state,30,call('a4'))[0].mask,32)

    def test_corroboration_expiration_uses_both_clock_errors(self):
        for expiry in (23,24,25):
            state = self.warm(uncertainty_ns=2)
            a = call('a2')
            state.begin(20,[a],[])
            ok = state.finish([done(a)],complete=True,corroborations=[Assignment(a,20,expiry)])
            self.assertEqual(ok,expiry>24)
            nxt = begin(state,25,call('a3'))[0]
            self.assertEqual((nxt.bound,nxt.mask),(expiry>24,32 if expiry>24 else ALL))

    def test_completion_required_even_with_same_tick_corroboration(self):
        state = self.warm()
        a,b = call('a2'),call('b2','b')
        state.begin(20,[a,b],[proof(b)])
        self.assertFalse(state.finish([done(b)],complete=True,corroborations=[simultaneous(a)]))
        x,y = begin(state,21,call('a3'),call('b3','b'))
        self.assertEqual((x.bound,x.mask,y.mask),(False,ALL,32))

    def test_cannot_repair_an_invalid_early_proof(self):
        a = call('a2')
        for proofs in ([proof(a),proof(a)],[proof(call('a2','b'))],
                       [simultaneous(a)],[simultaneous(a,21)]):
            state = self.warm()
            self.assertFalse(state.begin(20,[a],proofs)[0].bound)
            state.finish([done(a)],complete=True,corroborations=[simultaneous(a)])
            self.assertFalse(begin(state,21,call('a3'))[0].bound)

    def test_duplicate_after_prior_and_foreign_key(self):
        a,b = call('a2'),call('b2','b')
        state = self.warm()
        original = begin(state,20,a,b)
        self.assertFalse(state.finish([done(a),done(b)],complete=True,
                                      corroborations=[simultaneous(a)]))
        x,y = begin(state,21,call('a3'),call('b3','b'))
        self.assertFalse(x.bound)
        self.assertEqual(y.mask,32)
        self.assertEqual([x.mask for x in original],[32,4])
        state = self.warm()
        state.begin(20,[a],[])
        self.assertFalse(state.finish([done(a)],complete=True,corroborations=[simultaneous(b)]))
        self.assertFalse(state.valid)

    def test_corroborated_request_stays_single_use(self):
        state = self.warm()
        a = call('a2')
        state.begin(20,[a],[])
        self.assertTrue(state.finish([done(a)],complete=True,corroborations=[simultaneous(a)]))
        self.assertFalse(begin(state,21,call('a2','b'))[0].bound)
        self.assertFalse(state.valid)

    def test_exhaustive_small_streams_match_tasks_except_pending(self):
        # Compare full masks and bindings, including ambiguous results from
        # service changes, for every subset of delayed records in six calls.
        for flags in product((False,True),repeat=6):
            plain,delayed = Tasks(*fixture()),DeferredTasks(*fixture())
            for i in range(4):
                tick = 10+i
                calls = (call(f'a{i}',service=1+int(i>=1)),call(f'b{i}','b'))
                subset = flags[2*i:2*i+2] if i<3 else (False,False)
                early = [proof(c) for c,wait in zip(calls,subset) if not wait]
                later = [simultaneous(c,tick) for c,wait in zip(calls,subset) if wait]
                expected = begin(plain,tick,*calls)
                actual = delayed.begin(tick,calls,early[::-1])
                for standard,candidate,wait in zip(expected,actual,subset,strict=True):
                    self.assertEqual(candidate,Decision(reason='pending') if wait else standard)
                results = [done(calls[0]),done(calls[1],503,observed=i!=1)]
                self.assertTrue(plain.finish(results,complete=True))
                self.assertTrue(delayed.finish(results[::-1],complete=True,corroborations=later[::-1]))


if __name__ == '__main__':
    unittest.main()
