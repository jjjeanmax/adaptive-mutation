from unittest import TestCase

from receipt54 import compare


class Prefix(TestCase):
    def test_other_position(self):
        r = compare([(3,'i')], [(5,'g')], [], [2,5])
        self.assertTrue(r['only_other_prior'] and r['first_later'])
        self.assertFalse(r['own_prior'])

    def test_strict_cutoff(self):
        r = compare([(2,'i'),(2,'j')], [(2,'g')], [], [2])
        self.assertTrue(r['multiple_first'] and r['first_tied'] and r['no_prior_anywhere'])
        self.assertFalse(r['only_other_prior'])

    def test_same_item_with_two_receipts(self):
        r = compare([(5,'i')], [(1,'g'),(4,'i')], [], [1])
        self.assertTrue(r['actor_same'])
        self.assertFalse(r['multiple_prior_items'])

    def test_lost_and_gained(self):
        a = compare([(4,'i')], [(1,'g')], [5], [1])
        b = compare([(4,'i')], [(1,'g'),(5,'q')], [3], [1])
        self.assertTrue(a['lost_balance'] and a['actor_different'])
        self.assertTrue(b['gained_balance'] and b['prior_reversed'])

    def test_unrecorded_user(self):
        r = compare([(5,'')], [(1,'')], [], [1])
        self.assertTrue(r['actor_unknown'])
        self.assertFalse(r['actor_same'])

    def test_same_time_ambiguous_user(self):
        r = compare([(5,'a')], [(1,'a'),(1,'b')], [5], [1,2])
        self.assertTrue(r['actor_unknown'] and r['reversal_tied'] and r['own_and_other_prior'])
