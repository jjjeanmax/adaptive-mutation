import unittest

from phase_request_common_window import CommonWindow, overlap, Episode, Call, Result, Seen, OPEN, CATALOG


def episode(low,high):
    return Episode(0,low,high,True,9,'id')


class RecoveryTests(unittest.TestCase):
    def test_strict_order(self):
        for a,b,expected in [((1,5),(3,7),True),((1,5),(5,7),False),((3,4),(1,2),False),
                             ((-1,4),(1,6),True),((-1,6),(-1,4),False)]:
            self.assertEqual(overlap(episode(*a),episode(*b)),expected)
            self.assertEqual(overlap(episode(*b),episode(*a)),expected)

    def simulate(self,*,offset=0,swap=False,trusted=True,drop=False,notice=False,age=0,
                 same=False,other=0,mask=8,late=False):
        a,b = ('a','b') if not swap else ('b','a')
        m = CommonWindow()
        seq = [(1,a,a,401),(5,a,a+'2',200),(2+offset,b,b,401),(12,b,b+'2',200)]
        receipts = []
        for t,old,new,z in sorted(seq):
            token = old+new
            m.issue(63,t,Call(token,old,'POST',other if old==b else 0,OPEN))
            m.close(Result(token,new,z,False),z==200,trusted)
            if z==200 and (not drop or old==a):
                receipts.append(Seen(token,new,13 if late else t))
        return m.issue(mask,13+age,Call('x',a+'2','GET',0,CATALOG),receipts,changed=notice)

    def test_identical_after_swap(self):
        self.assertEqual(self.simulate(),(8,9,9,9,9))
        self.assertEqual(self.simulate(swap=True),self.simulate())

    def test_one_side_late(self):
        self.assertEqual(self.simulate(offset=7),(8,9,8,8,8))

    def test_same_time_boundaries(self):
        self.assertEqual(self.simulate(offset=3),(8,9,8,8,8))

    def test_missing_proof(self):
        self.assertEqual(self.simulate(trusted=False),(8,9,9,8,9))

    def test_missing_receipt(self):
        self.assertEqual(self.simulate(drop=True),(8,)*5)

    def test_withdrawal(self):
        self.assertEqual(self.simulate(notice=True),(8,)*5)

    def test_other_service(self):
        self.assertEqual(self.simulate(other=1),(8,)*5)

    def test_expired(self):
        self.assertEqual(self.simulate(age=250_000_000),(8,)*5)

    def test_existing_routine(self):
        for value in (1,9,63):
            self.assertEqual(self.simulate(mask=value),(value,)*5)

    def test_current_receipt_rejected(self):
        with self.assertRaises(ValueError):
            self.simulate(late=True)

    def test_current_outcome_hidden(self):
        m = CommonWindow()
        call = Call('t','b','GET',0,CATALOG)
        self.assertEqual(m.issue(8,0,call),(8,)*5)
        with self.assertRaises(ValueError):
            m.issue(8,1,call)
        with self.assertRaises(ValueError):
            m.close(Result('x','a',200,False),None,False)

    def test_same_tick_ambiguity(self):
        m = CommonWindow()
        for token in ('t','u'):
            m.issue(8,1,Call(token,'before','POST',0,OPEN))
            m.close(Result(token,token,200,False),True,True)
        m.issue(8,2,Call('v','t','GET',0,CATALOG))
        self.assertFalse(m.lines)


if __name__ == '__main__':
    unittest.main()
