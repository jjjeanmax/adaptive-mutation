"""Short synthetic timelines for the passive consumer. Times are in nanoseconds."""
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import duration101 as d


def evaluate(starts,labels,rows,stop):
    """Each arrival is (validation complete, request cut, new phase or 6)."""
    totals,phase,transitions = Counter(),[Counter() for _ in range(6)],{}
    with localcontext() as ctx:
        ctx.prec = 48
        spans = d.intervals(starts,labels,stop)
        d.observe(spans,rows,totals,phase,transitions,stop)
        return d.result(totals,phase,transitions)


class ActiveTime(unittest.TestCase):
    def test_deadline_is_relative_to_cut(self):
        self.assertEqual(d.DUE,250_000_000)
        # 50 ms spent waiting leave exactly 200 ms of valid state.
        s = evaluate([0],[3],[(60_000_000,10_000_000,3)],300_000_000)
        r = s['observed_ns']
        self.assertEqual((r['nothing'],r['correct'],r['expired']),
                         ('60000000','200000000','40000000'))

    def test_no_reply_and_delivery_outside_observation(self):
        for rows in ([],[(40,1,1),(41,2,1)]):
            s = evaluate([2,10],[0,1],rows,40)
            self.assertEqual(s['observed_ns']['nothing'],'38')
            self.assertEqual(s['unlabelled_ns'],'2')
            self.assertEqual(s['arrivals']['outside'],len(rows))
            self.assertEqual(s['transitions']['q01'],dict(n=1,hit=0,paired=0))

    def test_arrival_after_deadline_never_becomes_active(self):
        for delay in (d.DUE,d.DUE+1):
            s = evaluate([0],[2],[(delay,0,2)],delay+100)
            self.assertEqual(s['observed_ns']['correct'],'0')
            self.assertEqual(s['observed_ns']['expired'],'100')

    def test_simultaneous_and_late_older_replies(self):
        rows = [(15,10,5),(15,12,4),(22,11,3),(18,8,2)]
        for order in (rows,rows[::-1]):
            s = evaluate([0],[4],order,30)
            self.assertEqual(s['arrivals'],dict(applied=1,superseded=3,outside=0))
            self.assertEqual(s['observed_ns']['correct'],'15')
            self.assertEqual(s['observed_ns']['wrong'],'0')

    def test_unknown_retires_known_until_expiry(self):
        s = evaluate([0],[4],[(2,1,4),(7,6,6),(8,5,4)],d.DUE+10)
        r = s['observed_ns']
        self.assertEqual((r['correct'],r['unknown'],r['expired']),('5',str(d.DUE-1),'4'))
        self.assertEqual(s['arrivals']['superseded'],1)

    def test_fractional_boundaries_distinguish_initial_and_stale_errors(self):
        starts = [Decimal('0.25'),Decimal('4.375'),Decimal('12.12500000000000000001')]
        s = evaluate(starts,[0,3,4],[(1,0,0),(6,5,2),(10,9,3),(13,12,4)],15)
        r = s['observed_ns']
        self.assertEqual(Decimal(s['unlabelled_ns']),Decimal('0.25'))
        self.assertEqual(Decimal(r['nothing']),Decimal('0.75'))
        self.assertEqual(Decimal(r['previously_correct']),Decimal('2.49999999999999999999'))
        self.assertEqual(Decimal(r['wrong']),Decimal('6.49999999999999999999'))
        self.assertEqual(Decimal(r['correct']),Decimal('7.50000000000000000001'))
        self.assertEqual(Decimal(s['phase_ns'][3]['previously_correct']),Decimal('1.625'))

    def test_at_exact_change_new_label_applies(self):
        s = evaluate([0,5],[0,3],[(1,0,0),(5,4,3)],10)
        self.assertEqual(s['observed_ns']['correct'],'9')
        self.assertEqual(s['observed_ns']['wrong'],'0')
        self.assertEqual(s['transitions']['q03']['hit'],0)


class Transitions(unittest.TestCase):
    def test_transition_deadline_inclusive_but_cut_strict(self):
        start = 100
        for delay,cut,hit in [(d.DUE,101,1),(d.DUE+1,102,0),(1,100,0)]:
            s = evaluate([0,start],[3,4],[(10,5,3),(start+delay,cut,4)],start+d.DUE+20)
            self.assertEqual(s['transitions']['q34'],dict(n=1,hit=hit,paired=hit))

    def test_short_phase_and_interruption_at_receipt(self):
        # The response to cut 11 arrives exactly when q4 ends.
        s = evaluate([0,10,12],[3,4,5],[(5,4,3),(12,11,4),(14,13,5)],20)
        self.assertEqual(s['transitions']['q34']['hit'],0)
        self.assertEqual(s['transitions']['q45'],dict(n=1,hit=1,paired=0))
        self.assertEqual(s['phase_ns'][4]['previously_correct'],'2')
        self.assertEqual(s['phase_ns'][5]['previously_correct'],'0')

    def test_only_newest_survives_simultaneous_arrivals(self):
        s = evaluate([0,10],[3,4],[(5,4,3),(20,13,4),(20,14,6)],30)
        self.assertEqual(s['transitions']['q34']['hit'],0)
        self.assertEqual(s['observed_ns']['unknown'],'10')

    def test_pair_requires_last_preceding_cut_to_be_visible_and_right(self):
        for pending in ([(12,8,3)],[(9,8,6)],[(9,8,2)],[(10,8,3)]):
            s = evaluate([0,10],[3,4],[(5,4,3),*pending,(18,15,4)],30)
            self.assertEqual(s['transitions']['q34'],dict(n=1,hit=1,paired=0))

    def test_pair_requires_unexpired_status_up_to_change(self):
        for delta,paired in [(0,1),(1,0)]:
            change = 10+d.DUE+delta
            s = evaluate([0,change],[3,4],[(15,10,3),(change+2,change+1,4)],change+5)
            self.assertEqual(s['transitions']['q34'],dict(n=1,hit=1,paired=paired))


class InvalidInput(unittest.TestCase):
    def test_duplicate_cut_or_invalid_receipt(self):
        for rows in ([(4,2,3),(5,2,4)],[(2,3,1)],[(0,-1,2)],[(2,1,7)]):
            with self.assertRaises(ValueError):
                evaluate([0],[0],rows,10)

    def test_invalid_reference(self):
        for ts,qs in [([],[]),([1,1],[0,1]),([-1],[0]),([10],[0]),([0],[6]),
                      ([0,1],[0]),([0,Decimal('1e-21')],[0,1])]:
            with self.assertRaises(ValueError):
                evaluate(ts,qs,[],10)


if __name__ == '__main__':
    unittest.main()
