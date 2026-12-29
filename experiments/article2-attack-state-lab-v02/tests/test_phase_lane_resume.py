import unittest

from phase_lane_links import MS
from phase_lane_resume import ResumeLanes


class ResumeTest(unittest.TestCase):
    def setUp(self):
        self.x = ResumeLanes()
        self.x.update(200*MS, [[100*MS,200,0,1]], [[[101*MS,200]],[[103*MS,404]]])

    def tick(self, i, ok=True, trusted=True, first=None):
        return self.x.update(i*MS, [], [first or [],[]], ok, continuous=trusted)

    def test_silence_never_unlocks_an_old_response(self):
        self.assertEqual(self.tick(250, False), [None]*2)
        self.assertEqual(self.tick(300), [None]*2)
        self.assertEqual(self.tick(350), [None]*2)
        self.assertEqual(len(self.x.http), 1)

    def test_distinct_barrier_and_fresh_reply_per_lane(self):
        self.tick(250, False)
        left,right = self.tick(300, first=[[249*MS,200],[250*MS,401]])
        self.assertIsNone(right)
        self.assertIsNotNone(left)
        self.assertEqual([x[1] for x in self.x.lanes[0]], [200,401])
        self.assertIsNone(self.tick(350)[1])

    def test_untrusted_once_is_enough_to_reset(self):
        self.tick(250, False)
        self.tick(300, False, False)
        self.tick(350, False)
        self.tick(400, first=[[360*MS,200]])
        self.assertEqual(self.x.lanes, [[(360*MS,200)],[]])
        self.assertFalse(self.x.http)

    def test_default_clears(self):
        self.x.update(250*MS, [], [[],[]], False)
        self.assertEqual(self.x.lanes, [[],[]])

    def test_repeated_outages(self):
        self.tick(250, False)
        self.assertIsNotNone(self.tick(300,first=[[251*MS,401]])[0])
        self.tick(350, False)
        self.assertEqual(self.tick(400,first=[[349*MS,200]]), [None]*2)

    def test_history_expires_during_outage(self):
        for i in range(250,2201,50):
            self.tick(i, False)
        self.assertFalse(self.x.http)
        self.assertEqual(self.x.lanes, [[],[]])

    def test_bad_flag_and_poisoning(self):
        with self.assertRaises(ValueError):
            self.tick(250,False,1)
        with self.assertRaises(ValueError):
            self.tick(250)

    def test_no_invalid_tail(self):
        self.tick(250,False)
        with self.assertRaises(ValueError):
            self.tick(300,first=[[239*MS,200]])
