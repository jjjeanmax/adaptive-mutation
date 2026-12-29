import unittest

from phase_admission_watch import AdmissionWatch, WAIT, EXPIRY


class WatchTests(unittest.TestCase):
    def setUp(self):
        self.now = 10
        self.lane = AdmissionWatch(lambda: self.now)
        self.token = self.lane.admit()
        self.stamp = self.now

    def begin(self):
        self.assertEqual(self.lane.received(self.token,self.stamp), self.now+WAIT)

    def test_strict_limit(self):
        self.begin()
        self.now += WAIT-1
        self.assertIsNone(self.lane.poll(self.token,available=True))
        self.now += 1
        self.assertEqual(self.lane.poll(self.token,available=True),self.now)
        self.assertEqual(self.lane.current(),self.now)
        self.now = self.stamp+EXPIRY
        self.assertIsNone(self.lane.current())

    def test_lost_opening_in_log(self):
        self.begin()
        self.lane.admit()
        self.now += WAIT
        self.assertIsNone(self.lane.poll(self.token,available=True))

    def test_slow_reply(self):
        self.now += EXPIRY-WAIT
        self.assertIsNone(self.lane.received(self.token,self.stamp))

    def test_wrong_owner(self):
        other = AdmissionWatch(lambda:self.now)
        x = other.admit()
        self.assertIsNone(self.lane.received(x,self.now))
        self.begin()
        self.now += WAIT
        self.assertIsNone(self.lane.poll(x,available=True))
        self.assertIsNone(other.poll(self.token,available=True))
        self.assertEqual(self.lane.poll(self.token,available=True),self.now)
        self.lane.admit()
        self.assertIsNone(self.lane.current())

    def test_conflict(self):
        self.begin()
        self.now += WAIT
        self.assertIsNone(self.lane.poll(self.token,available=False))
        self.assertIsNone(self.lane.poll(self.token,available=True))
        self.assertIsNone(self.lane.received(self.token,self.now))

    def test_time_went_back(self):
        self.begin()
        self.now = 0
        self.assertIsNone(self.lane.current())
        self.now += EXPIRY
        self.assertIsNone(self.lane.admit())

    def test_lost_binding(self):
        self.begin()
        self.lane.invalidate()
        self.now += WAIT
        self.assertIsNone(self.lane.poll(self.token,available=True))
        self.assertIsNone(self.lane.admit())

    def test_reply_before_admission(self):
        self.assertIsNone(self.lane.received(self.token,self.stamp-1))
        self.assertIsNone(self.lane.admit())

    def test_old_reply_new_generation(self):
        new = self.lane.admit()
        self.assertIsNone(self.lane.received(self.token,self.stamp))
        self.assertEqual(self.lane.received(new,self.stamp),self.stamp+WAIT)
