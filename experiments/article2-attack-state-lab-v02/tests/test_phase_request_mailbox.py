import unittest
from multiprocessing import get_context
from unittest.mock import patch

from phase_request_mailbox import ALL, LIMIT, Invocation, SharedGroup, EntryReader


class TestMailbox(unittest.TestCase):
    def setUp(self):
        self.fake = patch('phase_request_mailbox.perf_counter_ns',return_value=60)
        self.now = self.fake.start()
        self.addCleanup(self.fake.stop)
        self.box = SharedGroup(get_context('spawn'),3)
        self.consumer = EntryReader(self.box)
        self.box.publish(5, 10, 4, 17, (1, 16, ALL))

    def take(self, i=10, gen=5, slot=1, start=30, opened=4, live=True):
        return self.consumer.take(Invocation(i,gen,slot), opened, start, live=live)

    def test_consumption(self):
        self.assertEqual(self.take(), (1, True))
        self.assertEqual(self.take(), (ALL, False))
        self.assertEqual(self.take(11,slot=2), (16, True))
        self.assertEqual(self.take(12,slot=3), (ALL, True))

    def test_late_publication_and_mismatch(self):
        self.assertEqual(self.take(start=16), (ALL, False))
        self.assertEqual(self.take(), (ALL, False))
        self.assertEqual(self.take(11,slot=1), (ALL, False))
        self.assertEqual(self.take(12,slot=3,opened=3), (ALL, False))
        self.assertEqual(self.take(13,slot=4), (ALL, False))

    def test_no_wait_or_second_try(self):
        with self.box._lock:
            self.assertEqual(self.take(), (ALL, False))
        self.assertEqual(self.take(), (ALL, False))
        self.assertEqual(self.take(11,slot=2), (16, True))

    def test_restart_and_replay(self):
        self.assertEqual(self.take(13,6), (ALL, False))
        self.box.publish(6,13,4,50,(2,4))
        self.assertEqual(self.take(13,6,start=60), (ALL, False))
        self.assertEqual(self.take(14,6,2,60), (4, True))
        self.assertEqual(self.take(15,6,3,60), (ALL, False))
        with self.assertRaises(ValueError):
            self.box.publish(6,16,4,50,(8,))

    def test_cancel_deadline_and_future(self):
        self.assertEqual(self.take(live=False), (ALL, False))
        self.assertEqual(self.take(11,slot=2,start=61), (ALL, False))
        self.now.return_value = LIMIT+4
        self.assertEqual(self.take(12,slot=3), (ALL,False))

    def test_publication_validation(self):
        for line in ((6,12,4,5,(True,)), (6,12,4,5,(0,)), (6,12,4,5,(64,)),
                     (6,12,6,5,(1,)), (6,12,4,61,(1,)), (6,12,4,5,(1,2,3,4)),
                     (6,12,4,5,()), (6,1<<64,4,5,(1,))):
            with self.assertRaises(ValueError):
                self.box.publish(*line)
