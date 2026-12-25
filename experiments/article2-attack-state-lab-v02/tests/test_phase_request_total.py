import unittest
from itertools import product
from time import perf_counter_ns

from phase_request_checked import receive
from phase_request_history import ALL, Query, Completion
from phase_request_observer import Witness
from phase_request_reconciled import CompletedGroups, bucket
from phase_request_total import Window, Total, reconcile


W = Window('0', 0, 10)
T = Total(W, ('a','b'), 2, 10)


def counter():
    return CompletedGroups(([{} for _ in range(6)], 530000), {}, 10, 30)


def start(history, tick, *reports):
    if not history.advance(tick, reports):
        raise AssertionError('bad time or state')


def call(h, name, sid='s', after=None, service=0, status=None, evidence=None):
    state = h.state
    q = Query(name, sid, 1, 'POST')
    now = perf_counter_ns()
    receive(state, state.version, h.tick, q, q, now, True, state.owner,
            q, now, True, service, service)
    after = after or sid
    w = None if evidence is None else Witness(q, after, h.tick, 'auth', evidence)
    return Completion(q, after, status or 200, status is not None), w


def close(h, *group):
    if not h.finish(h.tick, group, complete=True):
        raise AssertionError('invalid history')


class Totals(unittest.TestCase):
    def test_all_partial_assignments(self):
        for n in range(1, 7):
            names = tuple(map(str, range(n)))
            for bits in product((False, True, None), repeat=n):
                known = dict(zip(names, bits))
                possible = [[] for _ in range(n+1)]
                for b in product((False,True), repeat=n):
                    if all(x is None or x == y for x,y in zip(bits,b)):
                        possible[sum(b)].append(b)
                for k, alternatives in enumerate(possible):
                    answer = reconcile(W, known, Total(W,names[::-1],k,10),11)
                    self.assertEqual(answer.reason == 'conflict', not alternatives)
                    expected = {}
                    for j, x in enumerate(bits):
                        vals = {row[j] for row in alternatives}
                        if x is None and len(vals) == 1:
                            expected[names[j]] = vals.pop()
                    self.assertEqual(answer.updates, expected)
                self.assertEqual(tuple(known.values()), bits)

    def test_shape_membership_and_time(self):
        known = dict(a=True,b=None)
        for t in (None, T._replace(received=9), T._replace(received=11),
                  T._replace(window=W._replace(scope='1')),
                  T._replace(window=W._replace(start=False)),
                  T._replace(keys=('a','x')), T._replace(keys=('a','a')),
                  T._replace(keys=('a','b','b')), T._replace(successes=True),
                  T._replace(successes=3), T._replace(successes=-1)):
            self.assertFalse(reconcile(W,known,t,11).updates)
        self.assertEqual(reconcile(W,known,T,10).reason, 'unavailable')
        self.assertEqual(reconcile(W,known,T,11).updates, {'b':True})
        self.assertFalse(reconcile(W,dict(a=1,b=None),T,11).updates)
        self.assertEqual(bucket('0',10,10), Window('0',10,20))

    def test_rotated_line_and_new_view(self):
        h = counter()
        start(h,1)
        close(h,call(h,'a',after='y',status=204),call(h,'b','y','z'))
        old = h.state.version
        self.assertEqual(h.state.owner.partial.rows['z'][-1][-1], None)
        start(h,11,T)
        self.assertIsNot(old,h.state.version)
        self.assertEqual(list(h.slots), ['z'])
        self.assertEqual(h.state.owner.partial.rows['z'][-1][-1], 0)
        self.assertEqual(h.stats['applied'],1)
        close(h,call(h,'c','z'))
        start(h,12,T)
        self.assertEqual(h.stats['applied'],1)

    def test_wrong_service_and_partial_list(self):
        h = counter()
        start(h,1)
        close(h,call(h,'a'),call(h,'b','z',service=2))
        start(h,11,T)
        self.assertEqual(h.stats['membership'],1)
        self.assertEqual(h.stats['applied'],0)

    def test_conflict_or_duplicate(self):
        for first, ev, reports in ((200,False,(T,)),(None,None,(T,T)),(500,None,(T,))):
            h = counter()
            start(h,1)
            close(h,call(h,'a',status=first,evidence=ev),call(h,'b'))
            start(h,11,*reports)
            self.assertEqual(h.stats['applied'],0)

    def test_disagreeing_totals_do_not_vote(self):
        h = counter()
        start(h,1)
        close(h,call(h,'a'),call(h,'b'))
        start(h,12,T,T._replace(successes=0))
        self.assertEqual(h.stats['disputed'],1)
        self.assertEqual(h.stats['applied'],0)

    def test_missing_early_late(self):
        for bad in (T._replace(received=9), T._replace(received=40), None):
            h = counter()
            start(h,1)
            close(h,call(h,'a'),call(h,'b'))
            start(h,41,bad)
            self.assertEqual(h.stats['applied'],0)
            self.assertFalse(h.known)

    def test_no_same_tick_change(self):
        h = counter()
        start(h,1)
        close(h,call(h,'a'),call(h,'b'))
        start(h,10,T)
        self.assertEqual(h.stats['applied'],0)
        close(h,call(h,'c'))
        start(h,11,T)
        self.assertEqual(h.stats['applied'],2)
        self.assertIsNone(h.state.owner.partial.rows['s'][-1][-1])

    def test_evicted_slots_not_reused(self):
        h = counter()
        start(h,1)
        close(h,call(h,'a'),call(h,'b'))
        start(h,10)
        close(h,*(call(h,'x'+str(i)) for i in range(49)))
        start(h,12,T._replace(received=11))
        self.assertEqual(h.stats['deduced'],2)
        self.assertEqual(h.stats['applied'],0)

    def test_wrong_count_can_be_in_range(self):
        known = dict(a=True,b=None)
        self.assertEqual(reconcile(W,known,T._replace(successes=1),11).updates,{'b':False})

    def test_pending_retired(self):
        h = counter()
        start(h,1)
        call(h,'a')
        self.assertFalse(h.advance(2,()))
        self.assertFalse(h.state.valid)
        self.assertIsNone(h.state.version)

    def test_bad_width(self):
        for w in (0,-1,True,0.2):
            with self.assertRaises(ValueError):
                CompletedGroups(None,None,w)
