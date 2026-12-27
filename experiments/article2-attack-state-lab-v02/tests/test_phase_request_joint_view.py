import unittest

from phase_request_history import Query, LIMIT, ALL
from phase_request_tasks import Call, Scope
from phase_request_joint_view import Catalog, Field, estimate


class JointView(unittest.TestCase):
    def setUp(self):
        self.call = Call(Scope("s", "a", 2), Query("k", "x", 2, "GET"), 0)
        self.fields = (Field(self.call, "e", (0, 0, 1, 1), 2),
                       Field(self.call, "e", (1, 0, 1, 0), 3))
        self.cat = Catalog(2, 0, "e", (("index", (3, 5, 6, 7)),))

    def observe(self, **kw):
        args = dict(call=self.call, catalog=self.cat, fields=self.fields,
                    start=1, at=4, classroom=True)
        args.update(kw)
        return estimate(**args)

    def test_explicit_closed_world(self):
        self.assertEqual(self.observe().phases, 9)
        self.assertEqual(self.observe(fields=self.fields[::-1]).phases, 9)
        self.assertEqual(estimate(self.call, self.cat, self.fields, start=1, at=4).phases, ALL)
        for flag in (1, None, "yes", False):
            self.assertEqual(self.observe(classroom=flag).phases, ALL)

    def test_overlap(self):
        cat = self.cat._replace(groups=self.cat.groups + (("values", (0, 1, 2, 3)),))
        self.assertEqual(self.observe(catalog=cat).phases, 41)
        self.assertEqual(self.observe(fields=self.fields[:1] * 2).phases, ALL)

    def test_dropped_update_wrong_subject_or_edition(self):
        for scope in (Scope("s", "a", 1), Scope("s", "b", 2), Scope("x", "a", 2)):
            old = self.call._replace(scope=scope)
            x, y = [f._replace(call=old) for f in self.fields]
            for fields in ((x, y), (x, self.fields[1])):
                self.assertEqual(self.observe(fields=fields).phases, ALL)
        self.assertEqual(self.observe(catalog=self.cat._replace(edition="f")).phases, ALL)
        self.assertEqual(self.observe(call=self.call._replace(
            query=self.call.query._replace(request="other"))).phases, ALL)

    def test_incomplete(self):
        for x in (None, (), self.fields[:1], self.fields + self.fields, (None, None)):
            self.assertEqual(self.observe(fields=x).phases, ALL)
        for bad in ((1, 2), (True,) * 4, ([],) * 4, "0000"):
            self.assertEqual(self.observe(fields=(self.fields[0]._replace(labels=bad),
                                                  self.fields[1])).phases, ALL)
        for groups in (None, (1,), (("x", ()),), (("index", (0, 1, 2, True)),)):
            self.assertEqual(self.observe(catalog=self.cat._replace(groups=groups)).phases, ALL)

    def test_deadline(self):
        self.assertEqual(self.observe(at=1 + LIMIT).phases, 9)
        for at in (0, 3, 2 + LIMIT, True, None):
            self.assertEqual(self.observe(at=at).phases, ALL)
        self.assertEqual(self.observe(start=3).phases, ALL)
