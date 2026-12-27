import json
import unittest
from audit246 import measure, OUT as AUDIT
import score246 as s
import verify246c as v
from phase_request_handler_history import DESCRIBE, FORWARD, OPEN
from phase_request_post_open import Access, Evidence, profiles, record
from phase_request_post_open_confirmed import Attempt, record as confirmed


class Audit(unittest.TestCase):
    def test_tied_clock_does_not_change_primary_reference(self):
        refs = [(9,9,'agent',4,3,True),(9,9,'agent',4,3,True)]
        cell = measure(refs,['before','after'],[(25,8)]*2,1,[])['totals']
        self.assertEqual(cell['primary_extra'],2)
        self.assertEqual(cell['ordered_extra'],1)
        self.assertEqual(cell['ordered_gain'],1)
        self.assertEqual(cell['ordered_gain_with_window'],0)
        self.assertEqual(cell['primary_full'],0)

    def test_primary_scores_and_order_are_distinct(self):
        primary = json.loads(s.OUT.read_bytes())
        audit = json.loads(AUDIT.read_bytes())
        self.assertEqual(primary['seal'],audit['seal'])
        for name,counts in audit['totals'].items():
            ref = primary['results']['r08b/'+name]
            self.assertEqual(counts['primary_passed'],ref['totals']['passed'])
            for k in ('correct','excluded'):
                self.assertEqual(counts['primary_'+k],sum(ref['cells'][f'q{q}'][k] for q in range(6)))
            self.assertEqual(counts['positive_sides'],0)
            self.assertEqual(counts['pair3'],3)
        self.assertEqual(audit['totals']['clean/objects']['primary_extra'],20)
        self.assertEqual(audit['totals']['clean/objects']['ordered_extra'],0)

    def test_frozen_tables_and_sensitivity(self):
        data = s.sealed()
        extra = json.loads(v.OUT.read_bytes())
        self.assertEqual(extra['seal'],s.LOCK)
        self.assertEqual(sum(r['n'] for r in extra['groups'].values()),458500)
        for mode,model in data['models'].items():
            table = Evidence(model).table
            extended = [k for k in table if len(k)==11]
            self.assertEqual(len(extended),9)
            self.assertTrue(all(table[k]==table[k[:7]] for k in extended))
            self.assertEqual(extra['changed']['r04/22/'+mode],[[222,[63,1,1,1],[63]*4]])
            self.assertNotIn('any',extra['groups']['r08b/'+mode])

    def test_transfer_requires_observed_success(self):
        start = ('POST',Access(0,OPEN,1),200)
        for code in (None,403,503,302,True,200,204):
            event = ('POST',Access(0,FORWARD,2),code)
            obj = Attempt()
            obj.closed(1,[start])
            old = obj.before(2)
            obj.closed(2,[event])
            self.assertEqual(obj.before(3),confirmed(old,*event))
            self.assertEqual(obj.before(3) is not None,code in (200,204))
            obj.closed(3,[start])
            self.assertFalse(obj.before(4).forwarded)

    def test_false_routine_refinement_is_withheld(self):
        seq = [('POST',Access(0,OPEN,1),200),('POST',Access(0,FORWARD,2),403),
               ('GET',Access(0,DESCRIBE,3),200)]
        for rows in s.sealed()['models'].values():
            for apply,expected in [(record,1),(confirmed,63)]:
                t = None
                for event in seq:
                    t = apply(t,*event)
                keys = profiles(t,'GET',Access(1,DESCRIBE,4))
                self.assertEqual(Evidence(rows).compare(63,[keys]),(63,expected,expected,expected))
