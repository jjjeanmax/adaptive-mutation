import unittest

from phase_copy_destination import (Binding, Object, Reservation, Reading, CopyObserver,
                                    Forecast, admissible, LIMIT_NS)


class CheckCopy(unittest.TestCase):
    def setUp(self):
        self.obs = CopyObserver()
        self.work = Binding('lane', 1, 'source', 'e')
        self.obs.begin(self.work, 1)
        self.a = Reservation(self.work,'A',Object(3,5),2)
        self.b = Reservation(self.work,'B',Object(3,6),3)
        self.opening = Reading(self.work,self.a.target,4)

    def test_exact(self):
        self.assertEqual(self.obs.observe(self.opening,(self.b,self.a),5).recipient,'A')

    def test_new_generation(self):
        self.test_exact()
        current = self.work._replace(generation=2)
        self.obs.begin(current,6)
        self.assertIsNone(self.obs.output.recipient)
        self.assertIsNone(self.obs.observe(Reading(current,self.a.target,9),
            (self.a._replace(seen=7),self.b._replace(seen=8)),10).recipient)

    def test_retarget(self):
        self.test_exact()
        self.assertEqual(self.obs.observe(Reading(self.work,self.b.target,6),
                         (self.a,self.b),7).recipient,'B')
        self.assertIsNone(self.obs.observe(self.opening,(self.a,self.b),8).recipient)

    def test_ambiguous(self):
        other = self.b._replace(target=self.a.target)
        self.assertIsNone(self.obs.observe(self.opening,(self.a,other),5).recipient)

    def test_duplicate(self):
        other = self.b._replace(recipient='A')
        self.assertIsNone(self.obs.observe(self.opening,(self.a,other),5).recipient)

    def test_other_volume(self):
        self.assertIsNone(self.obs.observe(self.opening._replace(handle=Object(6,5)),
                                           (self.a,self.b),5).recipient)

    def test_wrong_work(self):
        for i,k in enumerate(self.work._fields):
            changed = self.work._replace(**{k:2 if k=='generation' else 'mismatch'})
            stamp = 5+3*i
            self.assertIsNone(self.obs.observe(Reading(changed,self.a.target,stamp-1),
                                              (self.a,self.b),stamp).recipient)

    def test_missing(self):
        self.assertIsNone(self.obs.observe(self.opening,(self.a,),5).recipient)

    def test_no_current_value(self):
        self.assertIsNone(self.obs.observe(self.opening,(self.a._replace(seen=5),self.b),5).recipient)

    def test_no_expired(self):
        self.assertIsNone(self.obs.observe(self.opening,(self.a,self.b),1+LIMIT_NS).recipient)

    def test_no_invalid_object(self):
        self.assertIsNone(self.obs.observe(self.opening._replace(handle=Object(3,True)),
                                          (self.a,self.b),5).recipient)

    def test_source_error(self):
        actual = self.obs.observe(self.opening,(self.a._replace(target=self.b.target),
                                  self.b._replace(target=self.a.target)),5)
        self.assertEqual(actual.recipient,'B')  # a coherent swap cannot be detected locally

    def test_overlay(self):
        result = self.obs.observe(self.opening,(self.a,self.b),5)
        for mask in range(1,64):
            self.assertEqual(admissible(mask,result,frozenset('AB')),mask|1)
            self.assertEqual(admissible(mask,result,frozenset('B')),mask)
            self.assertEqual(admissible(mask,Forecast(None,'missing'),frozenset('AB')),mask)

    def test_no_reuse(self):
        self.test_exact()
        with self.assertRaises(ValueError):
            self.obs.begin(self.work,6)
        self.assertIsNone(self.obs.output.recipient)
