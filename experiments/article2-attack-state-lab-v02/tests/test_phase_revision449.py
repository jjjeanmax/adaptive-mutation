from dataclasses import replace
from unittest import TestCase

from phase_revision449 import Binding, Object, Order, Finding, assess


class RevisionCheck(TestCase):
    def setUp(self):
        self.target = Binding(7, 42, 3, 5, 6)
        self.obj = Object(6, 12, 991)
        self.plan = Order(self.target, self.obj)

    def test_issue_then_change(self):
        initial = assess(self.target, self.plan, self.obj)
        other = replace(self.obj, publication=992)
        self.assertIs(assess(self.target, self.plan, other), Finding.INCONSISTENT)
        self.assertIs(assess(self.target, self.plan, other, number_only=True),
                      Finding.CONSISTENT)
        self.assertIs(initial, Finding.CONSISTENT)

    def test_renewal(self):
        active = replace(self.target, epoch=4)
        obj = replace(self.obj, publication=992, public_number=13)
        self.assertIs(assess(active, self.plan, obj), Finding.INDETERMINATE)
        self.assertIs(assess(active, Order(active,obj), obj), Finding.CONSISTENT)
        self.assertIs(assess(active, Order(active,obj), self.obj), Finding.INCONSISTENT)

    def test_wrong_binding(self):
        for name in vars(self.target):
            key = replace(self.target, **{name: 100})
            self.assertIs(assess(key, self.plan, self.obj), Finding.INDETERMINATE)
        changed = replace(self.obj, resource=77)
        self.assertIs(assess(self.target, Order(self.target, changed), self.obj),
                      Finding.INDETERMINATE)
        self.assertIs(assess(self.target, self.plan, changed), Finding.INDETERMINATE)

    def test_missing_and_malformed(self):
        for v in (None, False, 0, "0", -1, 2.0):
            self.assertIs(assess(self.target, self.plan, replace(self.obj, publication=v)),
                          Finding.INDETERMINATE)
        self.assertIs(assess(None, self.plan, self.obj), Finding.INDETERMINATE)
        self.assertIs(assess(self.target, None, self.obj), Finding.INDETERMINATE)
        self.assertIs(assess(self.target, self.plan, None), Finding.INDETERMINATE)
        with self.assertRaises(TypeError):
            assess(self.target, self.plan, self.obj, number_only="yes")
