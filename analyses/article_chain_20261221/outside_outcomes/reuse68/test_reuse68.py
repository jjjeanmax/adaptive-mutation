"""Software checks on small histories. No corporate identifiers or labels."""
from itertools import product
import json
import unittest

from reuse68 import HERE, analyze, verify_counts


G, C, I = (1,0,0), (0,1,0), (0,0,1)


def match(batches, *, required=False, ignore=False):
    """Enumerate all injective choices, including leaving invoices unmatched."""
    states = {(frozenset(), 0)}
    index = 0
    for g,c,i in batches:
        for _ in range(0 if ignore else c):
            states = {(left - {v}, count) for left,count in states for v in left}
        for _ in range(i):
            choices = {(left - {v}, count + 1) for left,count in states for v in left}
            states = choices if required else choices | states
        states = {(left | frozenset(range(index,index + g)), count) for left,count in states}
        index += g
    return states


def options(batches, use_invoices):
    return [s for s,_ in match([(g,c,i if use_invoices else 0) for g,c,i in batches], required=True)]


class ReuseTests(unittest.TestCase):
    def test_strict_clock(self):
        row = analyze([(1,1,1), I, G, I])
        self.assertEqual(row['prior_none'],1)
        self.assertEqual(row['incompatible_prefix'],2)
        self.assertEqual(row['cancel_tied'],1)
        self.assertEqual(row['excluded_invoices'],3)

    def test_substitute_and_cancel(self):
        a,b = analyze([G,G,C,I]),analyze([G,C,G,I])
        self.assertEqual((a['one_ambiguous'],a['union_sum'],a['intersection_sum']),(1,2,0))
        self.assertEqual((b['unique'],b['union_sum'],b['intersection_sum']),(1,1,1))

    def test_same_time_invoice_batch(self):
        a = analyze([G, (0,0,2), I])
        self.assertEqual((a['raw_extra_first_tie'],a['raw_strict_repeat'],a['max_ignore']),(1,1,1))
        self.assertEqual(a['forced_before_repeat'],0)
        self.assertEqual(a['past_demands_impossible'],1)

    def test_no_reopening(self):
        a = analyze([G,I,I,C,G,I])
        self.assertEqual((a['survivor_tokens'],a['survivor_strict_repeat']),(2,1))
        self.assertEqual(a['forced_before_repeat'],1)
        self.assertEqual((a['max_ignore'],a['max_reserved']),(2,1))

    def test_consumption_is_an_extra_assumption(self):
        a = analyze([G,I,G,I])
        self.assertEqual(a['past_demands_unique'],2)
        self.assertEqual(a['unique'],1)

    def test_full_enumeration(self):
        alphabet = [G,C,I,(1,1,0),(1,0,1),(0,1,1),(2,0,0),(0,2,0),(0,0,2)]
        for n in range(5):
            for batches in product(alphabet,repeat=n):
                totals = analyze(batches)
                verify_counts(totals)
                self.assertEqual(totals['max_ignore'],max(v for _,v in match(batches,ignore=True)))
                assignments = match(batches)
                self.assertEqual(totals['excluded_items'],int(not assignments))
                if assignments:
                    self.assertEqual(totals['max_reserved'],max(v for _,v in assignments))
                # Probe the entire strict prefix at a single extra invoice.
                probe = analyze([*batches,I])
                for include in (False,True):
                    sets = options(batches,include)
                    if not sets:
                        key = 'past_demands_impossible' if include else 'incompatible_prefix'
                    else:
                        size = len(sets[0])
                        candidates = set.union(*(set(s) for s in sets))
                        common = set.intersection(*(set(s) for s in sets))
                        if not include:
                            self.assertEqual(probe['union_sum']-totals['union_sum'],len(candidates))
                            self.assertEqual(probe['intersection_sum']-totals['intersection_sum'],len(common))
                        pos = 0 if size == 0 else 1 if size > 1 else 2 if len(candidates) == 1 else 3
                        key = ('past_demands_' + ('exhausted','many','unique','ambiguous')[pos] if include
                               else ('none_left','many_left','unique','one_ambiguous')[pos])
                    self.assertEqual(probe[key]-totals[key],1,(batches,include,key))

    def test_saved_partitions(self):
        variants = json.loads((HERE/'counts.json').read_bytes())['results']
        self.assertEqual(set(variants),{'all_rows','distinct_time','distinct_fields'})
        for sample in variants.values():
            for case in sample.values():
                verify_counts(case)
            for k,n in sample['all'].items():
                self.assertEqual(n, sum(row[k] for tag,row in sample.items() if tag.startswith('goods_')))
                self.assertEqual(sample['required'][k],
                                 sum(row[k] for tag,row in sample.items() if tag.startswith('goods_true_')))


if __name__ == '__main__':
    unittest.main()
