"""A disputed primary link must not silently become a confirmation."""
import unittest

from phase_request_independent_choice import ALL, Confirmation, Decision, needed


class ConfirmationTest(unittest.TestCase):
    def test_symmetric_query_for_all_masks(self):
        for x in range(1,64):
            for y in range(1,64):
                ask = x!=y and (x & (x-1)==0 or y & (y-1)==0)
                self.assertEqual(needed(x,y),ask)
                self.assertEqual(needed(x,y),needed(y,x))
                d = Decision(x,y,1,3)
                self.assertEqual(d.request is not None,ask)
                self.assertEqual(d.take(2),x|y)

    def test_exact_task_and_lane(self):
        for branch,mask in enumerate((16,3)):
            d = Decision(16,3,7,10)
            msg = Confirmation(d.request,branch,7)
            self.assertEqual(d.take(9,(msg,)),mask)
            self.assertEqual(d.take(9,(msg,)),ALL)

    def test_unrelated_duplicate_conflicting_future_or_stale(self):
        other = Decision(2,8,2,9)
        for variant in range(12):
            d = Decision(2,8,2,9)
            ok = Confirmation(d.request,0,3)
            bad = ((),(Confirmation(other.request,1,3),),(ok,ok),
                   (ok,Confirmation(d.request,1,3)),(ok._replace(received=1),),
                   (ok._replace(received=6),),(ok._replace(received=7),),
                   (ok._replace(lane=True),),(ok._replace(lane=-1),),
                   (ok._replace(lane=2),),[ok],(tuple(ok),))[variant]
            self.assertEqual(d.take(6,bad),10)
            self.assertEqual(d.take(7,(ok,)),ALL)

    def test_invalid_args_and_no_current_use(self):
        for invalid in (False,0,64,-1,None,0.5):
            d = Decision(invalid,2,0,3)
            self.assertIsNone(d.request)
            self.assertEqual(d.take(2),ALL)
        for now in (1,6,7,True,3.0):
            d = Decision(1,2,2,6)
            self.assertEqual(d.take(now,(Confirmation(d.request,1,2),)),ALL)
        self.assertEqual(Decision(1,2,3,3).take(3),ALL)

    def test_ambiguous_alternatives_do_not_need_a_request(self):
        for x,y in ((1,1),(3,5),(21,42)):
            d = Decision(x,y,0,5)
            self.assertIsNone(d.request)
            self.assertEqual(d.take(4,(Confirmation(None,0,1),)),x|y)
