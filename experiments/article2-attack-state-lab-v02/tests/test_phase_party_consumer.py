import unittest

import phase_party_binding as m
from phase_party_consumer import Consumer


class ConsumerTest(unittest.TestCase):
    def setUp(self):
        key = (1, 2, 3, 4, 5, 6, 7)
        def note(data):
            return m.info.Observation(key, 1, 2, 500, data)
        self.s = m.Snapshot(key, (1, 1, 1), *(
            m.Witness(role, 1, True, note(data)) for role, data in
            zip(m.ROLES, (((0, 7),), ((0, 7),), (7,)))))
        self.rows = note(((8, 4, 5, 4, 4), (5, 4, 8, 4, 4)))
        self.program = note((4, -1, -12))
        self.c = Consumer()
        self.c.replace(self.s, self.rows, self.program)

    def test_apply_once(self):
        ticket = self.c.prepare(10)
        value = self.c.issue(ticket, 20, 30)
        self.assertEqual(value, m.Report(1, 1, 63, 500))
        for now in (33, 40, 500, True):
            self.assertIs(self.c.consume(ticket, value, 20, 30, 40, now), m.EMPTY)
        self.assertIs(self.c.consume(ticket, value, 20, 30, 40, 50), value)
        self.assertIs(self.c.consume(ticket, value, 20, 30, 40, 51), m.EMPTY)
        self.assertIs(self.c.issue(ticket, 20, 30), m.EMPTY)

    def test_restoration(self):
        for changed in ((2, 1, 1), (1, 2, 1), (1, 1, 2)):
            ticket = self.c.prepare(10, teaching=True)
            value = self.c.issue(ticket, 20, 30)
            self.assertEqual(value.compatible, 1)
            self.c.replace(self.s._replace(revisions=changed), self.rows, self.program)
            self.assertIsNone(self.c.prepare(11))
            self.c.replace(self.s, self.rows, self.program)
            self.assertIsNotNone(self.c.prepare(12))
            self.assertIs(self.c.consume(ticket, value, 20, 30, 40, 50), m.EMPTY)

    def test_inputs(self):
        self.assertIsNone(Consumer().prepare(10))
        for value in (None, 0, 2, 500):
            self.assertIsNone(self.c.prepare(value))
        t = self.c.prepare(10)
        self.assertIs(self.c.issue(t, 10, 30), m.EMPTY)
        self.assertIs(self.c.issue(t, 30, 30), m.EMPTY)
        self.assertIs(self.c.issue(t, 30, 500), m.EMPTY)
        self.c.replace(self.s, self.rows, self.program._replace(data=(0, 0, 0)))
        self.assertIsNone(self.c.prepare(10))
        self.assertIs(self.c.issue(t, 20, 30), m.EMPTY)

    def test_equal_local_readings(self):
        from phase_party_consumer import LocalSequence
        c = LocalSequence()
        c.replace(self.s, self.rows, self.program)
        ticket = c.prepare(10)
        value = c.issue(ticket, 20, 20)
        self.assertIsNot(value, m.EMPTY)
        self.assertIs(c.issue(ticket, 20, 20), m.EMPTY)
        self.assertIs(c.consume(ticket, value, 20, 20, 20, 21), value)
        self.assertIs(c.consume(ticket, value, 20, 20, 20, 22), m.EMPTY)
        ticket = c.prepare(10)
        self.assertIs(c.consume(ticket, ticket.answer, 20, 20, 20, 21), m.EMPTY)
        for args in [(21, 21, 21, 22), (20, 20, 21, 22), (20, 21, 20, 22),
                     (20, 21, 21, 21), (20, 21, 21, 500)]:
            ticket = c.prepare(10)
            value = c.issue(ticket, 20, 21)
            self.assertIs(c.consume(ticket, value, *args), m.EMPTY)
        ticket = c.prepare(10)
        self.assertIs(c.issue(ticket, 20, 19), m.EMPTY)
        value = c.issue(ticket, 20, 20)
        c.replace(self.s, self.rows, self.program)
        self.assertIs(c.consume(ticket, value, 20, 20, 20, 21), m.EMPTY)
