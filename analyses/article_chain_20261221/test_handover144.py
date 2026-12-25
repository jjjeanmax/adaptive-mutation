"""Synthetic tests for the passive handover audit. No private inputs needed."""
from collections import Counter, defaultdict
import unittest

import handover144 as h


def ref(time, q, j, returned=None, actor='agent'):
    at = h.clock(time)
    stop = h.clock(returned) if returned is not None else at
    return (at, stop, actor, q, None, False, None, j, None, stop)


def run(steps, spans, end=24):
    return dict(observation_end_s=end,
                truth=[dict(time_s=t,state=q) for t,q in steps],
                episodes=[dict(started_s=a,ended_s=b) for a,b in spans])


def score(edge, rows, answers, local=None):
    counts, delays = Counter(), defaultdict(list)
    h.observations(edge,rows,answers,counts,delays,local or {})
    return counts, delays


class Handover(unittest.TestCase):
    def test_idle_end_does_not_inherit_the_next_episode_or_the_other_actor(self):
        record = run([(0,0),(1,3),(2,0),(4,5),(24,0)],[(0,2),(3,24)])
        rows = [ref(1.1,3,1),ref(2,0,2),ref(2.1,0,2,actor='legit'),
                ref(3.2,0,2),ref(4.2,5,3)]
        totals = Counter()
        a,b,c = h.segments(record,rows,totals)
        self.assertEqual((a.calls,b.calls,c.calls),((0,),(1,),(4,)))
        self.assertEqual(totals['outside_horizon'],1)
        self.assertEqual(totals['other_episode_calls_ignored'],1)
        counts, delays = score(b,rows,[8,1,1,1,32])
        self.assertEqual(counts['inclusive_right'],1)
        self.assertEqual(counts['followup'],0)
        self.assertEqual(counts['no_followup'],1)
        self.assertEqual(counts['right'],0)
        self.assertEqual(delays,{'inclusive_from_change':[0]})

    def test_repeated_phase_does_not_repair_a_miss(self):
        record = run([(0,0),(1,1),(2,3),(3,1)],[(0,24)])
        rows = [ref(1.1,1,1),ref(2.1,3,2),ref(3.1,1,3)]
        a,b,c = h.segments(record,rows,Counter())
        answers = [63,8,2]
        first, delays = score(a,rows,answers)
        self.assertEqual(first['first_covered_ambiguous'],1)
        self.assertEqual(first['right'],0)
        self.assertEqual(delays,{'wait':[h.clock(0.1)]})
        self.assertEqual(score(b,rows,answers)[0]['both_sides_right'],0)
        self.assertEqual(score(c,rows,answers)[0]['both_sides_right'],1)

    def test_equal_registration_is_separate_and_budget_origins_differ(self):
        rows = [ref(1,1,1),ref(1,1,1),ref(1.2,1,1),ref(1.25,1,1,1.26)]
        edge = h.Change(h.clock(1),1,(0,1,2,3),None)
        counts, delays = score(edge,rows,[1,2,6,2])
        self.assertEqual(counts['tied_changes'],1)
        self.assertEqual(counts['tied_exclusion'],1)
        self.assertEqual(counts['tied_calls'],2)
        self.assertEqual(counts['tied_with_room'],0)
        self.assertEqual(counts['inclusive_right_250'],1)
        self.assertEqual(counts['right_250'],0)
        self.assertEqual(counts['exact_250'],1)
        self.assertEqual(counts['from_observation_250'],1)
        self.assertEqual(counts['first_hit_has_room'],1)
        self.assertEqual(delays['from_change'],[h.WINDOW])
        self.assertEqual(delays['from_observation'],[h.clock(0.05)])

    def test_exactly_250_ms_from_first_observation_is_late(self):
        rows = [ref(1.05,5,1),ref(1.3,5,1)]
        edge = h.Change(h.clock(1),5,(0,1),None)
        counts, delays = score(edge,rows,[1,32])
        self.assertEqual(counts['first_excluded'],1)
        self.assertEqual(counts['from_observation_250'],0)
        self.assertEqual(counts['from_observation_exact_250'],1)
        self.assertEqual(delays['from_observation'],[h.WINDOW])

    def test_local_cost_never_changes_the_archive_delay(self):
        rows = [ref(1.1,2,1),ref(1.2,2,1,1.21)]
        edge = h.Change(h.clock(1),2,(0,1),None)
        counts, delays = score(edge,rows,[4,4],{'1/0':[False,True]})
        self.assertEqual(counts['1/0/first_hit'],0)
        self.assertEqual(counts['1/0/any_hit'],1)
        self.assertEqual(counts['first_hit_has_room'],0)
        self.assertEqual(counts['right_250_with_room'],1)
        self.assertEqual(delays['from_change'],[h.clock(0.1)])

    def test_followup_tie_cannot_be_broken_by_selecting_a_correct_mask(self):
        rows = [ref(1.1,4,1),ref(1.1,4,1)]
        edge = h.Change(h.clock(1),4,(0,1),None)
        with self.assertRaises(ValueError):
            score(edge,rows,[1,16])

    def test_nonpositive_or_overlapping_episodes_rejected(self):
        for spans in ([(0,0)],[(0,1),(1,24)],[(0,3),(2,24)],[]):
            record = run([(0,0),(1,1)],spans)
            with self.assertRaises(ValueError):
                list(h.segments(record,[],Counter()))

    def test_delay_statistics_keep_fractional_ns(self):
        self.assertEqual(h.summary([]),{'n':0})
        delays = [h.UNIT*i for i in range(20)]
        delays[0] = 1
        self.assertEqual(h.summary(delays),dict(n=20,minimum='0.000000000001',
                                                middle=['9','10'],p95='18',maximum='19'))

    def test_timing_tapes_match_across_sizes_repeats_and_implementations(self):
        old = h.read('times143')['batches']
        checked = h.read('times143c')['batches']
        nrows = len(h.p.unpack(old['1/clean/0'][1]))
        masks, local = h.tapes(old,checked,0,'clean',nrows)
        self.assertEqual(set(local),{'1/0','1/1','1/2','256/0'})
        self.assertTrue(all(len(t)==len(masks)==nrows for t in local.values()))
        with self.assertRaises(ValueError):
            h.tapes(old,checked,1,'clean',0)
