from dataclasses import replace
import unittest

from phase_binding443e import Key, Receipt, check


class BindingTest(unittest.TestCase):
    def setUp(self):
        self.key = Key('catalog', 5, 1)
        self.value = Receipt(self.key, True, 2, 100)

    def test_exact_instance_and_revision(self):
        self.assertIs(check(self.key,self.value,95,101,2), True)
        self.assertIs(check(self.key,self.value,95,101,3), False)
        self.assertIs(check(self.key,replace(self.value, endpoint_was_live=False),95,101), False)

    def test_reject_other_identities(self):
        for k in (Key('other',5,1), Key('catalog',4,1), Key('catalog',5,2), Key('catalog',5,True)):
            self.assertIsNone(check(k, self.value, 95, 101))
            self.assertIsNone(check(self.key, replace(self.value,key=k), 95, 101))

    def test_expired_or_missing(self):
        self.assertIsNone(check(self.key,None,95,101))
        for t in (94, 102, True):
            self.assertIsNone(check(self.key,replace(self.value, issued=t),95,101))
