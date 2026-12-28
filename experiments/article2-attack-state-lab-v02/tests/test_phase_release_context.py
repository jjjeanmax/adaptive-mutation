"""Release metadata is an auxiliary observation, never a phase or an intent label."""
from dataclasses import replace
import unittest

from phase_release_context import Finding, Notice, ReleaseContext, Update
from phase_release_snapshot import Branch, Context
from phase_release_freshness import Request, Reader, Checked, assess, on_time


class Jobs(unittest.TestCase):
    def setUp(self):
        self.c = ReleaseContext()
        self.c.document('a', 'lib', '1', 1)
        self.c.observe(Notice(2, 2, 11, True, 'a'))

    def test_strict_before(self):
        self.assertEqual(self.c.issue(2, 'lib', '1').finding, Finding.TIED)
        self.assertEqual(self.c.issue(3, 'lib', '1').finding, Finding.MATCH)

    def test_concurrent(self):
        self.c.observe(Notice(3, 3, 12, True, 'b'))
        self.assertEqual(self.c.issue(4, 'lib', '1').finding, Finding.MULTIPLE)
        self.c.observe(Notice(5, 5, 11, False, None))
        self.assertEqual(self.c.issue(6, 'lib', '1').finding, Finding.MISSING)

    def test_unknown_parent(self):
        self.c.observe(Update(4, 3, 'b', ()))
        self.assertEqual(self.c.issue(5, 'lib', '2', refresh=True).finding, Finding.UNBOUND)

    def test_direct_update(self):
        self.c.observe(Update(4, 3, 'b', ('a',)))
        self.c.document('b', 'lib', '2', 5)
        self.assertEqual(self.c.issue(6, 'lib', '2').finding, Finding.DIFFERENT)
        self.assertEqual(self.c.issue(6, 'lib', '2', refresh=True).finding, Finding.MATCH)

    def test_reused_job(self):
        self.c.observe(Notice(3, 3, 11, False, None))
        with self.assertRaises(ValueError):
            self.c.observe(Notice(4, 4, 11, True, 'b'))


class Snapshots(unittest.TestCase):
    def setUp(self):
        self.b = Branch()
        self.b.update(4, 3, 'a', 'b')
        self.b.file(5, 'b', 'lib', '2')

    def test_current(self):
        self.assertEqual(self.b.decide(5, 'lib', '2').context, Context.UNKNOWN)
        self.assertEqual(self.b.decide(6, 'lib', '2').context, Context.DECLARED)

    def test_missing_support(self):
        self.assertEqual(self.b.decide(6, 'lib', '3').context, Context.UNKNOWN)
        self.b.publication(6, 1, 'lib', '2')
        self.assertEqual(self.b.decide(6, 'lib', '3').context, Context.UNKNOWN)
        self.assertEqual(self.b.decide(7, 'lib', '3').context, Context.CONFLICT)
        self.assertEqual(self.b.decide(8, 'lib', '2').context, Context.UNKNOWN)

    def test_conflicting_files(self):
        self.b.file(6, 'b', 'lib', '3')
        self.assertEqual(self.b.decide(7, 'lib', '3').context, Context.UNKNOWN)

    def test_gap_is_sticky(self):
        self.b.update(6, 6, 'x', 'y')
        self.b.update(7, 7, 'y', 'z')
        self.b.file(8, 'z', 'lib', '4')
        self.assertEqual(self.b.decide(9, 'lib', '4').context, Context.UNKNOWN)

    def test_scope(self):
        self.assertTrue(self.b.decide(6, 'lib', '2', job_revision='a', job_start=2).changed)
        for job, t in [('a', 3), ('b', 1), ('x', 2)]:
            answer = self.b.decide(7, 'lib', '2', job_revision=job, job_start=t)
            self.assertEqual(answer.context, Context.UNKNOWN)

    def test_no_document_reuse(self):
        self.b.update(6, 6, 'b', 'c')
        self.b.file(7, 'b', 'lib', '2')
        self.assertEqual(self.b.decide(8, 'lib', '2').context, Context.UNKNOWN)


class Readback(unittest.TestCase):
    def setUp(self):
        self.view = Reader('org/repo', 'main')
        self.q = Request(1, 'org/repo', 'main', 'lib', 9)
        self.view.advance([(2, 'a', 'b', {'lib': '1'}), (4, 'b', 'c', {'lib': '2'})])
        self.reply = self.view.lookup(self.q)

    def test_refresh(self):
        out = assess(self.q, self.reply, '2', (2, 'b'), [])
        self.assertEqual(out, Checked(Context.UNKNOWN, Context.DECLARED))

    def test_stale_answer(self):
        for cached in [(7, 'd'), (4, 'd')]:
            self.assertEqual(assess(self.q, self.reply, '2', cached, []), Checked())
        self.assertIsNone(self.view.lookup(self.q))
        self.assertIsNone(self.view.lookup(replace(self.q, serial=2, cut=7)))

    def test_crossed_request(self):
        for field in [dict(package='other'),dict(branch='next'),dict(serial=2),
                      dict(repository='other'),dict(cut=10),dict(serial=True)]:
            changed = replace(self.q, **field)
            self.assertEqual(assess(changed, self.reply, '2', None, []), Checked())

    def test_no_reply(self):
        self.assertEqual(assess(self.q, None, '2', (4, 'c'), []), Checked())

    def test_late(self):
        out = assess(self.q, self.reply, '2', (4, 'c'), [])
        self.assertEqual(out.conserved, Context.DECLARED)
        self.assertEqual(on_time(out, 250_000_000), out)
        for age in [250_000_001, -1, True]:
            self.assertEqual(on_time(out, age), Checked())

    def test_registry_prefix(self):
        for t, want in [(8, Context.CONFLICT), (9, Context.UNKNOWN), (10, Context.UNKNOWN)]:
            self.assertEqual(assess(self.q, self.reply, '3', (4, 'c'),
                                    [('lib', '2', t)]).refreshed, want)
        self.assertEqual(assess(self.q, self.reply, '3', (4, 'c'),
                                [('other', '2', 2)]), Checked())

    def test_common_loss(self):
        old = Reader('org/repo', 'main')
        old.advance([(2, 'a', 'b', {'lib': '1'})])
        result = assess(self.q, old.lookup(self.q), '2', (2, 'b'), [('lib','1',3)])
        self.assertEqual(result, Checked(Context.CONFLICT, Context.CONFLICT))

    def test_gap(self):
        self.view.advance([(10, 'extra', 'd', {'lib': '3'})])
        self.assertIsNone(self.view.lookup(replace(self.q, serial=2, cut=11)))


if __name__ == '__main__':
    unittest.main()
