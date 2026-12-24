"""Hand-derived examples for both clocks, first transitions and routine alerts."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import audit98 as a


def trace():
    return [[1,6,6,6,6] for _ in range(477)]


def score(log,ts=(0,),qs=(0,),routine=False):
    cells,stats = a.table(),a.detail()
    a.count(cells,stats,log,list(ts),list(qs),routine)
    return cells,stats


class IndependentCount(unittest.TestCase):
    def test_selective_branches_independent_at_both_instants(self):
        for r,v,c,o in product((0,2,6),repeat=4):
            log = trace()
            log[0] = [1,r,v,c,o,99]
            log[1] = [1,2,0,6,1,99]
            cells,_ = score(log,[0,220_000_000],[0,2])
            for i,name in enumerate(a.RULES):
                first = (r,v,c)[i%3]
                direct = i<3 or first==o!=6
                code = first if direct else (2,0,6)[i%3]
                anchor = cells[name][0]
                self.assertEqual(anchor['n'],1)
                self.assertEqual(anchor['hit'],int(direct and code==0))
                self.assertEqual(anchor['wrong'],int(code not in (0,6)))
                self.assertEqual(anchor['unknown'],int(code==6))
                self.assertEqual(anchor['use_n'],int(direct))
                actual = 0 if direct else 2
                received = cells[name][actual]
                self.assertEqual(received['use_hit'],int(code==actual))
                self.assertEqual(received['use_wrong'],int(code not in (actual,6)))
                self.assertEqual(received['use_unknown'],(0 if direct else 118)+int(code==6))

    def test_first_change_at_anchor_and_second_change_at_receipt(self):
        log = trace()
        log[0] = [1,4,4,4,4]
        log[4] = [1,5,4,6,5]
        log[5] = [1,4,0,6,1]
        cells,stats = score(log,[0,200_000_000,450_000_001],[4,5,0])
        self.assertEqual(cells['instant'][4]['hit'],0)
        self.assertEqual(cells['instant'][5]['hit'],1)
        self.assertEqual(stats['instant']['use5_as4'],1)
        self.assertEqual(stats['instant']['use5'],2)
        self.assertEqual(stats['volume']['first_still5_as4'],1)
        self.assertEqual(stats['volume']['in_time_wrong'],1)
        self.assertEqual(stats['selective_volume']['as0'],1)
        self.assertEqual(stats['selective_volume']['in_time_wrong'],0)
        self.assertEqual(stats['selective_volume']['first_still5'],0)
        self.assertEqual(stats['constant']['in_time_unknown'],1)
        self.assertEqual(stats['selective_constant']['in_time_unknown'],0)
        for d in stats.values():
            self.assertEqual((d['transitions'],d['first']),(1,1))

    def test_multiple_changes_before_first_cut_and_no_double_count(self):
        log = trace()
        log[0] = [1,0,5,4,0]
        _,stats = score(log,[0,1,2,3],[4,5,4,5])
        d = stats['instant']
        self.assertEqual((d['transitions'],d['first'],d['as0']),(2,1,1))
        self.assertEqual((d['first_still5_as0'],d['use5_as0']),(1,1))
        self.assertEqual(stats['volume']['hit'],1)
        self.assertEqual(stats['constant']['as4'],1)

    def test_matching_label_after_return_is_late(self):
        log = trace()
        log[1] = [1,5,4,0,5]
        _,d = score(log,[0,1,201_000_000,240_000_000],[4,5,3,5])
        self.assertEqual(d['selective95']['late'],1)
        self.assertEqual(d['selective95']['first_still5'],0)
        self.assertEqual(d['selective_volume']['use5_as4'],1)
        self.assertEqual(d['selective_constant']['use5_as0'],1)

    def test_horizon_never_received_and_no_next_row(self):
        log = trace()
        log[-1] = [1,5,4,0,5]
        cells,stats = score(log,[0,23_999_999_999,24_000_000_000],[4,5,0])
        for name in a.RULES:
            self.assertEqual(cells[name][5]['use_n'],0)
            self.assertEqual(stats[name]['first'],1)
        self.assertEqual(stats['selective95']['late'],1)
        self.assertEqual(stats['selective_volume']['unknown'],1)
        self.assertEqual(stats['selective_constant']['unknown'],1)
        self.assertEqual(stats['volume']['wrong'],1)
        self.assertEqual(stats['constant']['as0'],1)

    def test_due_inclusive_carries_intermediate_queue(self):
        for extra in (0,1):
            log = trace()
            log[3][0] = 299_999_998+extra
            log[4] = [1,5,6,4,6]
            log[5] = [1,5,5,5,6]
            cells,stats = score(log,[0,300_000_000],[4,5])
            self.assertEqual(cells['instant'][5]['hit'],1)
            for name in a.RULES[3:]:
                self.assertEqual(stats[name]['hit'],1-extra)
                self.assertEqual(stats[name]['late'],extra)
                self.assertEqual(cells[name][5]['use_hit'],1-extra)

    def test_routine_denominators_requests_and_runs(self):
        log = trace()
        log[0] = [1,1,0,6,1]
        log[4] = [1,2,0,6,2]
        log[-1] = [1,1,3,6,3]
        _,d = score(log,routine=True)
        for name in a.RULES:
            self.assertEqual(d[name]['routine_requests'],120)
            self.assertEqual(d[name]['routine_receipts'],119)
            self.assertEqual(d[name]['routine_runs'],1)
        self.assertEqual((d['instant']['alerts'],d['instant']['alert_runs']),(3,1))
        self.assertEqual((d['instant']['use_alerts'],d['instant']['use_alert_runs']),(2,1))
        self.assertEqual((d['volume']['alert_runs'],d['volume']['use_alert_runs']),(1,0))
        self.assertEqual(d['constant']['alert_runs'],0)
        _,other = score(log)
        self.assertEqual(other['instant']['alert_runs'],0)

    def test_reject_invalid_timing_class_or_routine_flag(self):
        for row in ([0,0,0,0,0],[1,6,6,6,7],[1,6,False,6,6]):
            with self.assertRaises(ValueError):
                score(trace()[:-1]+[row])
        with self.assertRaises(ValueError):
            score(trace(),[0],[5],True)
        with self.assertRaises(ValueError):
            score(trace()[:-1])

    def test_exact_gate_and_independent_reference_fields(self):
        tables = {'test':a.table()}
        for cells in tables['test'].values():
            for row in cells:
                row.update(n=20,hit=16,wrong=1,use_n=40,use_hit=32,use_wrong=2)
            cells[0]['hit'] -= 1
            cells[1]['use_wrong'] += 1
        saved = deepcopy(tables)
        for counts in a.verify('unit',tables,saved).values():
            self.assertEqual([counts[k] for k in a.GATES],[5,5,4])
        for key in a.FIELDS:
            row = saved['test']['selective_constant'][5]
            row[key] += 1
            with self.assertRaises(ValueError):
                a.verify('unit',tables,saved)
            row[key] -= 1


if __name__=='__main__':
    unittest.main()
