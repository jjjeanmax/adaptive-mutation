"""Numerical controls outside the timing series, all on separate inputs."""
import unittest
from contextlib import closing
from unittest.mock import patch

import diagnostic291t as z


class Guards(unittest.TestCase):
    def setUp(self):
        self.cell=z.slot(z.a.get_context('spawn'))

    def test_read(self):
        with closing(z.c.book(1000)) as db:
            op=z.Work(db,self.cell)
            b,m,p,e,r,t,v=op.read(7)
            self.assertEqual(v,500500)
            self.assertTrue(b<m<=p<e<=r<t)
            self.assertEqual(self.cell.value,-7)

    def test_new_operation(self):
        with closing(z.c.book(2048)) as db:
            op=z.Work(db,self.cell)
            before=op.read(2)
            after=op.read(3)
            self.assertTrue(before[-2]<after[0])
            self.assertEqual(self.cell.value,-3)

    def test_no_rows_no_start(self):
        with closing(z.c.book(0)) as db:
            op=z.Work(db,self.cell)
            with self.assertRaises(ValueError):
                op.read(3)
            self.assertEqual(op.progress,0)
            self.assertEqual(self.cell.value,-3)

    def test_shorter_than_callback_period(self):
        with closing(z.c.book(4)) as db:
            op=z.Work(db,self.cell)
            with self.assertRaises(ValueError):
                op.read(1)
            self.assertEqual(op.progress,0)

    def test_retired(self):
        self.cell.value=-5
        self.assertFalse(z.may_send(self.cell,5))

    def test_wrong_ticket(self):
        self.cell.value=23
        with patch.object(z,'now',side_effect=[1,z.s.LIMIT_NS+2]):
            self.assertFalse(z.may_send(self.cell,24))

    def test_live(self):
        self.cell.value=23
        self.assertTrue(z.may_send(self.cell,23))

    def test_lost(self):
        self.assertEqual(z.receive_active(None,True,8,8),0)

    def test_completed_between_send_and_receive(self):
        self.assertEqual(z.receive_active(('ok',),True,8,-8),0)

    def test_still_waiting(self):
        self.assertEqual(z.receive_active(('ok',),True,8,-7),0)

    def test_received(self):
        self.assertEqual(z.receive_active(('ok',),True,8,8),1)

    def test_stale_generation(self):
        data=z.WIRE.pack(b'old',1,0,1,1)
        with self.assertRaises(ValueError):
            z.unpack(data,('old',('a','b')),2,2)


if __name__=='__main__':
    unittest.main()
