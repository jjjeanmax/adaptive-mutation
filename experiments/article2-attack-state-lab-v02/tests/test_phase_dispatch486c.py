import unittest
from unittest.mock import patch
from phase_dispatch486c import Dispatcher, Lane, Slot


class MockObserver:
    def issue(self, rank, primary, backup):
        zero = (0,0,0)
        both = (3,1,2) if primary or backup else zero
        return both if primary else zero, both, both

    def finish(self, code):
        pass


@patch('phase_dispatch486c.Observer', MockObserver)
class PublicationTests(unittest.TestCase):
    def test_consumed_empty_slot_cannot_be_revised(self):
        s, worker = Slot(), Lane(())
        self.assertIsNone(s.snapshot()[1])
        worker.receive(0,'source','G')
        worker.publish(0,s)
        self.assertIsNotNone(s.published)
        with self.assertRaises(ValueError):
            s.snapshot()

    def test_only_one_copy_and_no_reordering(self):
        s, worker = Slot(), Lane(())
        worker.receive(0,'source','G')
        worker.receive(0,'source','G')
        with self.assertRaises(ValueError):
            worker.receive(0,'main','D')
        worker.publish(0,s)
        worker.receive(0,'main','G')
        worker.finish(0,None)
        self.assertEqual((worker.late,worker.duplicate),(1,1))
        self.assertEqual(s.snapshot()[1][3],(0,0,0,3,1,2,3,1,2,3))
        with self.assertRaises(ValueError):
            worker.receive(2,'main','C')

    def test_separate_same_rank(self):
        a,b = object(),object()
        left,right = Slot(),Slot()
        with Dispatcher(()) as d:
            d.submit(a,Lane.receive,0,'main','C')
            d.submit(b,Lane.publish,0,right)
            d.submit(a,Lane.publish,0,left)
            d.submit(b,Lane.finish,0,None)
            d.submit(a,Lane.finish,0,200)
        self.assertEqual(right.snapshot()[1][3],(0,)*10)
        self.assertEqual(left.snapshot()[1][3],(3,1,2)*3+(1,))

    def test_unpaired_finish(self):
        with self.assertRaises(ValueError):
            with Dispatcher(()) as d:
                d.submit(object(),Lane.finish,0,200)

    def test_unclosed_and_reused_slot(self):
        with self.assertRaises(ValueError):
            with Dispatcher(()) as d:
                d.submit(object(),Lane.publish,0,Slot())
        a,b = Lane(()),Lane(())
        slot = Slot()
        a.publish(0,slot)
        with self.assertRaises(ValueError):
            b.publish(0,slot)

    def test_no_ready_observation(self):
        w = Lane(())
        s = Slot()
        w.publish(0,s)
        w.receive(0,'source','C')
        self.assertEqual(s.snapshot()[1][3],(0,)*10)
        self.assertEqual(w.late,1)
