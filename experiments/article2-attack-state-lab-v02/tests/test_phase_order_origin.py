"""Neutral serial trajectories. No text from an archive is used."""
from fractions import Fraction
import unittest

from phase_order_origin import Match, OriginTable, Prefix, cells, words
from phase_order_scope import Evidence, Relation


ZERO = Match(False, False, False, False, False)
UNSEEN = ZERO._replace(new=True)
RECENT = UNSEEN._replace(last_reply=True)
EARLIER = UNSEEN._replace(older_reply=True)
KNOWN = ZERO._replace(assigned=True)
REPEATED = ZERO._replace(requested=True)
NA = Relation(None, None, None)
ROW = Evidence((0, 1), (0,), False, False, False, True, NA, NA, (1, 2))


def make():
    return Prefix("violet", {"book"}, {"shelf"})


def replay(replies):
    reader = make()
    frames = []
    for i, (args, answer) in enumerate(zip(
            ({}, {"book": "coral"}, {"shelf": "peach mint"}, {"book": "plum"}),
            replies, strict=True), 1):
        frames.append(reader.request(i, args))
        reader.close(i, answer)
    return frames


class PrefixTests(unittest.TestCase):
    def test_only_string_values_and_separate_fields(self):
        self.assertEqual(words({"hidden": [12345, None, True, {"title": "Snow слива"}]}),
                         {"snow", "слива"})
        r = make()
        self.assertEqual(r.request(1, {"book": ["violet"], "other": "jade",
                                       "shelf": {"jade": 12345}}),
                         (Match(True, False, True, False, False), KNOWN, ZERO))
        r.close(1, {"label": ["jade", "marble", "VIOLET"]})
        # Mentioned or already requested words cannot become new via a reply.
        self.assertEqual(r.request(2, {"book": "jade", "shelf": "violet marble"}),
                         (Match(True, True, True, True, False),
                          REPEATED, RECENT._replace(assigned=True)))

    def test_only_completed_replies_and_both_ablations(self):
        values = ("coral peach", "mint plum", "plum", None)
        full = replay(values)
        odd_missing = replay((None, values[1], None, None))
        all_missing = replay((None,)*4)
        self.assertEqual(full[0], (ZERO,)*3)
        self.assertEqual(full[1], (RECENT, RECENT, ZERO))
        self.assertEqual(full[2][2], RECENT._replace(older_reply=True))
        self.assertEqual(full[3][1], RECENT._replace(older_reply=True))
        self.assertEqual(odd_missing[1], (UNSEEN, UNSEEN, ZERO))
        self.assertEqual(odd_missing[2][2], RECENT)
        self.assertEqual(odd_missing[3][1], EARLIER)
        self.assertEqual(all_missing[1][1], UNSEEN)
        for live, odd, blank in zip(full, odd_missing, all_missing, strict=True):
            self.assertTrue(all(not bit.last_reply and not bit.older_reply for bit in blank))
            for variant in (live, odd):
                self.assertEqual(list(cells(ROW, variant, False)),
                                 list(cells(ROW, blank, False)))
        self.assertNotEqual(list(cells(ROW, odd_missing[-1], True)),
                            list(cells(ROW, full[-1], True)))

    def test_current_or_future_reply_cannot_affect_prefix(self):
        original = replay((None, None, None, None))
        altered = replay((None, "coral mint", "peach plum", "plum"))
        self.assertEqual(original[:2], altered[:2])
        self.assertEqual(altered[2][2], RECENT)
        self.assertEqual(original[2][2], UNSEEN)

    def test_trajectory_isolation_and_copy_on_close(self):
        a,b = make(),make()
        a.request(1, {"book": "stone"})
        answer = {"note": ["paper"]}
        a.close(1, answer)
        answer["note"].append("sand")
        self.assertEqual(b.request(1, {"book": "stone paper"})[1], UNSEEN)
        self.assertEqual(a.request(2, {"book": "sand", "shelf": "stone paper"})[1:],
                         (UNSEEN, RECENT._replace(requested=True)))

    def test_invalid_steps_do_not_advance(self):
        r = make()
        for position in (True, 0, 2, 1.0):
            with self.assertRaises(ValueError):
                r.request(position, {})
        with self.assertRaises(ValueError):
            r.request(1, [])
        with self.assertRaises(ValueError):
            r.close(1, "late")
        self.assertEqual(r.request(1, {}), (ZERO,)*3)
        with self.assertRaises(ValueError):
            r.request(2, {"book": "sand"})
        for position in (True,0,2):
            with self.assertRaises(ValueError):
                r.close(position, "sand")
        r.close(1, None)
        with self.assertRaises(ValueError):
            r.close(1, "sand")
        self.assertEqual(r.request(2, {"book": "sand"})[1], UNSEEN)


class OriginTableTests(unittest.TestCase):
    def test_hierarchy_and_anonymity(self):
        signature = make().request(1, {"book": "violet", "shelf": "marble"})
        equivalent = Prefix("garden", {"item"}, {"place"}).request(
            1, {"item": "garden", "place": "window"})
        self.assertEqual(signature, equivalent)
        for enabled in (True, False):
            paths = list(cells(ROW, signature, enabled))
            self.assertEqual(len(paths), 8)
            self.assertEqual(paths, list(cells(ROW, equivalent, enabled)))
            self.assertEqual(paths[:2], [(),(False,)])
            self.assertNotIn("violet", repr(paths))
            self.assertNotIn("shelf", repr(paths))
            other = list(cells(ROW, (signature[0], signature[2], signature[1]), enabled))
            self.assertEqual(paths[:4], other[:4])
            self.assertTrue(all(x!=y for x,y in zip(paths[4:],other[4:],strict=True)))

    def test_exact_smoothing_with_and_without_replies(self):
        yes = (RECENT, RECENT, ZERO)
        no = (UNSEEN, UNSEEN, ZERO)
        for enabled in (False, True):
            model = OriginTable(with_replies=enabled)
            for _ in range(3):
                model.add(ROW, yes, True)
            model.add(ROW, no, False)
            model.add(ROW._replace(outside=True), no, False)
            model.freeze()
            # First cell has 3/5 and prior 1/2 weighted by two.
            # Second cell has 3/4. The next six split only with replies.
            for signature, support in ((yes,(3,3)),(no,(0,1))):
                p = Fraction(4,7)
                p = (3+8*p)/12
                h,n = support if enabled else (3,4)
                for _ in range(6):
                    p = (h+8*p)/(n+8)
                hits,total,_ = model.estimate(ROW,signature)
                self.assertEqual(Fraction(hits,total),p)

    def test_unseen_branch_at_inclusive_limits(self):
        sig = (ZERO,)*3
        for sign in (False, True):
            for n in (17,18):
                model = OriginTable(with_replies=True)
                for _ in range(n):
                    model.add(ROW._replace(outside=True),sig,sign)
                model.freeze()
                h,t,result = model.estimate(ROW,sig)
                self.assertEqual(Fraction(h,t), Fraction(1+int(sign)*n,2+n))
                self.assertIs(result,sign if n==18 else None)

    def test_training_seal_and_invalid_signature(self):
        sig = (ZERO,)*3
        model = OriginTable(with_replies=False)
        with self.assertRaises(ValueError):
            model.freeze()
        with self.assertRaises(ValueError):
            model.estimate(ROW,sig)
        with self.assertRaises(ValueError):
            model.add(ROW,sig,1)
        for bad in (sig[:2], (ZERO,ZERO,ZERO._replace(new=1))):
            with self.assertRaises(ValueError):
                model.add(ROW,bad,True)
        self.assertFalse(model.counts)
        model.add(ROW,sig,False)
        model.freeze()
        with self.assertRaises(ValueError):
            model.add(ROW,sig,True)
        before = model.counts.copy()
        model.estimate(ROW,(EARLIER,EARLIER,ZERO))
        self.assertEqual(before,model.counts)


if __name__ == "__main__":
    unittest.main()
