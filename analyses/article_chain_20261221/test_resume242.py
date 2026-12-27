"""State transitions after a gap, with and without a past receipt."""
import unittest
from unittest.mock import patch

import test_observe242 as fixtures
from resume242 import GAP


class Paused(unittest.TestCase):
    def follow(self, variant, *, receipt=True, generation=True, kind=6):
        base = fixtures.SessionTest()
        base.setUp()
        s = base.s
        s.variant = variant
        self.assertEqual(base.issue()['main'], 63)
        base.finish()
        feed = s.feed

        def delayed(row):
            row['at'] += GAP
            if row['op'] == 'issue':
                row['calls'][0]['available'] += GAP
                row['calls'][0]['kind'] = kind
                if receipt:
                    row['receipts'] = [dict(token='c0', after='k', available=96)]
            else:
                row['issued'] += GAP
                row['until'] += GAP
                if row['op'] == 'work':
                    row['kind'] = kind
            return feed(row)

        if not generation:
            s.retire(base.frames[0], at=110)
        with patch.object(s, 'feed', delayed):
            result = base.issue(1, stamp=60 + GAP)
        return s.categories, result

    def test_receipt_without_fresh_instance(self):
        tags, answer = self.follow('union', generation=False)
        self.assertEqual(tags, ('unbound',))
        self.assertIsNone(answer['task'])
        self.assertEqual(answer['main'], 63)

    def test_no_receipt_means_no_history(self):
        tags, answer = self.follow('full', receipt=False)
        self.assertEqual(tags, ('unsupported',))
        self.assertEqual((answer['main'], answer['fixed']), (63,63))

    def test_current_kind_missing(self):
        tags, answer = self.follow('union', kind=0)
        self.assertEqual(tags, ('missing_kind',))
        self.assertEqual(answer['main'], 63)

    def test_new_request_uses_history_only_in_candidate_variants(self):
        for arm in ('union', 'full', 'control'):
            tags, answer = self.follow(arm)
            self.assertEqual(tags, ('renewed',))
            self.assertEqual(answer['main'].bit_count(), 6 if arm=='control' else 1)
            self.assertEqual(answer['token'], 'c1')
