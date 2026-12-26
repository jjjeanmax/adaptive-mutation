"""Closed timestamp deletions in the passive receiver. Invented data only."""
from itertools import product
import unittest

from phase_request_history import ALL, Query
from phase_request_omission import Observer, flags, omit
from phase_request_ranges import Path, Reading
from phase_request_recovery import Missing
from phase_request_resilient import Hint
from phase_request_series import Link
from test_phase_request_continuity import Parent, tables, Model, freq
from test_phase_request_projected import create, item
from phase_request_series_boundary import History


OPEN = (ALL,)*4


def model():
    # Fallback cells for A, B, C and either A, C or B, C.
    end = item(2, 3, method='POST')
    first = History().append(item(0))
    one = first.append(end).inputs()[1][0]
    two = first.append(item(1,2)).append(end).inputs()[1][0]
    parent = Parent([{}, {one:freq(0,10), two:freq(0,10)}, {}], [500000]*3)
    return Observer(tables()[0], Model(parent, {}, 500000), parent, (10,)*5)


def reading(t, x):
    if type(x) is Hint:
        return Reading(Query(x.request, x.before, None, x.method), x.service, t)
    return Reading(x.query, x.service, t)


def direct(tape, skip):
    # Rebuild from scratch. Each entry contains all admissible orders of
    # one timestamp, listed independently of the observer's link traversal.
    orders = [group for i,group in enumerate(tape) if i!=skip]
    result = set()
    for order in product(*orders):
        path = Path()
        for batch in order:
            for row in batch:
                path = path.append(row)
        result.add(path)
    return result


def direct_flags(tape, skip, row):
    # Count feasibility from the kept observations, never subtract counters.
    resources = [x.query.resource for i,group in enumerate(tape) if i!=skip
                 for x in group[0] if x.service==row.service]
    obj = row.query.resource
    if obj is not None and obj in resources:
        return (True,)
    if None in resources or obj is None and resources:
        return False, True
    return (False,)


class Omissions(unittest.TestCase):
    def assert_replay(self, obs, name, tape):
        recent = obs.closed_groups[name]
        self.assertEqual(len(recent), min(len(tape),2))
        for index,group in enumerate(recent):
            skip = len(tape)-len(recent)+index
            self.assertCountEqual(group.items(),tape[skip][0])
            self.assertEqual(omit(recent,index),direct(tape,skip))
            for host,obj in product((1,2,3,7),(None,0,1,3)):
                row = Reading(Query('now', name, obj, 'POST'),host,99)
                self.assertEqual(flags(row, obs.counts.get(name,{}),
                                       obs.gap_counts[name], group),
                                 direct_flags(tape,skip,row),(name,index,host,obj))

    def test_exact_replay_after_ties_and_multi_key_rotations(self):
        # The third group has a self-link, two rotations and a call on the
        # new key, all at the same tick. The rotations constrain the order.
        groups = (
            ((item(0), item(1,2,1,'POST')), ('a','a'), True),
            ((Hint('2','a','GET',1),), ('a',), False),
            ((item(3), Hint('4','a','POST',2), item(5,2,1,key='b'),
              Hint('6','c','GET',2)), ('a','b','c','c'), False),
            ((Hint('7','c','GET',1), item(8,3,1,'POST','c')), ('c','c'), True),
            ((item(9,3,1,'POST','c'),), ('d',), False),
        )
        for reverse in (True,False):
            obs = create(Observer)
            tape = []
            for t,(calls,keys,tied) in enumerate(groups):
                rows = tuple(reading(t,c) for c in calls)
                links = tuple(Link(row.query.request,k) for row,k in zip(rows,keys,strict=True))
                before = obs.closed_groups.copy()
                obs.begin(t, calls[::-1] if reverse else calls, complete=True)
                self.assertEqual(obs.closed_groups,before)
                self.assertTrue(obs.finish(links if reverse else links[::-1]))
                tape.append((rows,rows[::-1]) if tied else (rows,))
                self.assertEqual(set(obs.closed_groups),{keys[-1]})
                self.assertEqual(set(obs.gap_counts),{keys[-1]})
                self.assert_replay(obs,keys[-1],tape)

    def test_last_and_both_have_distinct_requirements(self):
        for host,expected in ((1,(ALL,2,ALL,ALL)),(2,(ALL,2,2,ALL)),(3,(ALL,2,2,2))):
            obs = model()
            for t in (0,1):
                obs.begin(t,(Hint(str(t),'a','GET',1+t),),complete=True)
                self.assertTrue(obs.finish((Link(str(t),'a'),)))
            result, = obs.begin(2,(item(2,host,method='POST'),),complete=True)
            self.assertEqual(result,expected)
            self.assertTrue(obs.finish((Link('2','a'),)))

    def test_same_time_calls_do_not_count_as_two_closed_groups(self):
        obs = model()
        calls = (Hint('x','a','GET',1), Hint('y','a','GET',2))
        self.assertEqual(obs.begin(0,calls,complete=True),(OPEN,OPEN))
        self.assertTrue(obs.finish((Link('y','a'),Link('x','a'))))
        self.assertEqual(len(obs.closed_groups['a']),1)
        result, = obs.begin(1,(item(2,3,method='POST'),),complete=True)
        self.assertEqual(result,(ALL,2,ALL,ALL))

    def test_missing_is_local_and_survives_rekey(self):
        obs = model()
        for t in (0,1):
            calls = tuple(Hint(key+str(t),key,'GET',1+t) for key in ('a','b'))
            obs.begin(t,calls,complete=True)
            self.assertTrue(obs.finish(tuple(Link(x.request,x.before) for x in calls)))
        self.assertEqual(obs.begin(2,(Missing('2','a'),),complete=True),(OPEN,))
        self.assertTrue(obs.finish((Link('2','c'),)))
        self.assertEqual(set(obs.closed_groups),{'b'})
        self.assertEqual(set(obs.gap_counts),{'b'})
        obs.begin(3,(Hint('3','c','GET',1),),complete=True)
        self.assertTrue(obs.finish((Link('3','d'),)))
        self.assertEqual(set(obs.closed_groups),{'b'})
        x,y = obs.begin(4,(item(4,3,method='POST',key='d'),
                           item(5,3,method='POST',key='b')),complete=True)
        self.assertEqual(x,OPEN)
        self.assertEqual(y,(ALL,2,2,2))
        self.assertTrue(obs.finish((Link('5','b'),Link('4','d'))))
        self.assertEqual(set(obs.gap_counts),{'b'})

    def test_invalid_callbacks_erase_committed_and_pending_history(self):
        for bad in ((), (Link('z','a'),), (Link('next',''),),
                    (Link('next','b'),Link('next','a'))):
            obs = create(Observer)
            obs.begin(0,(Hint('first','a','GET',1),),complete=True)
            self.assertTrue(obs.finish((Link('first','a'),)))
            obs.begin(1,(item('next'),),complete=True)
            self.assertFalse(obs.finish(bad))
            self.assertFalse(obs.valid or obs.closed_groups or obs.gap_counts or obs.readings)
            self.assertEqual(obs.begin(2,(item(3),),complete=True),(OPEN,))

    def test_bad_group_cannot_reuse_a_closed_or_invalid_history(self):
        for calls,complete in (((item('next',key='b'),),False),
                               ((item('next'),),True),
                               ((item('first',key='b'),),True),
                               ((Hint('next','b','GET',1,1),),True),
                               ((item(1,key='b'),item(1,key='b')),True)):
            obs = create(Observer)
            obs.begin(0,(Hint('first','a','GET',1),),complete=True)
            self.assertTrue(obs.finish((Link('first','b'),)))
            self.assertEqual(obs.begin(1,calls,complete=complete),(OPEN,)*len(calls))
            self.assertFalse(obs.valid or obs.closed_groups or obs.gap_counts or obs.readings)


if __name__ == '__main__':
    unittest.main()
