import unittest
from dataclasses import replace
from phase_checkpoint_review326b import Request, Review, forecast


class CheckpointReview(unittest.TestCase):
    def setUp(self):
        self.at = Request('reader', 'session', 'key', 11., 13)
        self.r = Review(Request('peer', 'other', 'key', 3., 4),
                        8., 9, ('key', 'model', 2, 'digest', 'creator'),
                        frozenset({'peer'}), False, 0)

    def test_external_only(self):
        self.assertEqual(forecast(self.at, [], [self.r])[0], (0, 0, 1, 1, 0, 1, 0))

    def test_source_boundaries(self):
        for delta in (dict(next_clock=11.), dict(next_stamp=13), dict(next_clock=None),
                      dict(next_stamp=4), dict(approved=True), dict(members={'reader','peer'}),
                      dict(members={'stranger'}), dict(revision=(*self.r.revision[:-1], 'peer'))):
            self.assertFalse(any(forecast(self.at, [], [replace(self.r, **delta)])[0]))
        for delta in (dict(actor='peer'), dict(session='other'), dict(object_id='other'),
                      dict(stamp=86_400_000_001)):
            self.assertFalse(any(forecast(replace(self.at, **delta), [], [self.r])[0]))

    def test_own_and_loss(self):
        own = replace(self.r, request=replace(self.r.request, actor='reader'),
                      members={'reader'}, approved=True)
        self.assertEqual(forecast(self.at, [own], [own])[0], (0, 1, 0, 1, 1, 1, 1))

    def test_conflict_and_future(self):
        changed = replace(self.r, revision=('key', 'model', 3, 'new', 'creator'), ordinal=1)
        self.assertEqual(forecast(self.at, [], [self.r, changed])[0], (0, 0, 0, 0, 1, 1, 0))
        later = replace(changed, request=replace(changed.request, clock=20., stamp=20),
                        next_clock=30., next_stamp=30)
        self.assertEqual(forecast(self.at, [], [self.r, later]), forecast(self.at, [], [self.r]))
