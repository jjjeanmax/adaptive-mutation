"""Short assignment histories, including ordinary mistakes and unobserved changes."""
from dataclasses import replace
import unittest

from .task_choice_path import ChoicePath, feasible
from .test_task_selection import create, FRAME, KEY, POLICY, GOOD, BAD

P = replace(POLICY, path_source="work-ledger")
A, B = (((-1, 0), (1, 0)), 0), (((-1, 0), (1, 0)), 1)
H = ChoicePath(KEY, P.path_source, "past", 1, 2, (A, B, B), ((1, 2),), -2, 1, True, True)
F = replace(FRAME, recorded_ns=3, lines=A[0])


def predict(history=H, role=(), frame=F):
    return create(role, P).decide(6, selection=frame, choice_path=history)


class PathTests(unittest.TestCase):
    def test_exact_or_changing(self):
        self.assertEqual(feasible((A, A, B, B), ((1, 2),), -2, 1), ((1, 1),))
        self.assertEqual(feasible((A, A, B, B), ((1, 1),), -2, 1), ())
        self.assertEqual(feasible((A, B, A, B), ((1, 3),), -2, 1), ())
        self.assertEqual(feasible((A, B, A, B), ((1, 3),)*3, -2, 1), ((1, 1),))
        self.assertEqual(feasible((B, A, None), ((1, 2),), -2, 1), ((-2, 0),))
        self.assertEqual(feasible((A, A, None), ((1, 2),), -2, 1), ((-2, 1),))
        self.assertEqual(feasible((A, B, A), ((1, 1), (1, 1)), -2, 1), ())

    def test_role_separation(self):
        for role, expected in [((), ["q0", "q2"]), ((BAD,), ["q2"]), ((GOOD,), ["q0"])]:
            p = predict(role=role)
            self.assertEqual(p["path_phases"], expected)
            self.assertEqual(p["selection_mechanisms"], (1, 2))
            self.assertEqual(p["path_mechanisms"], (2,))
            self.assertFalse(p["automatic_defender_action_authorized"])
        self.assertEqual(predict()["phases"], ["q0", "q1", "q2"])

    def test_conflict_and_reset(self):
        for path, frame, why in [(replace(H, history=(A, B, A)), F, "prefix_conflict"),
                                  (H, replace(F, hi=0), "input_conflict"),
                                  (replace(H, same_revision=False), F, "reset")]:
            p = predict(path, frame=frame)
            self.assertEqual(p["path_status"], why)
            self.assertEqual(p["path_phases"], p["phases"])

    def test_record_availability(self):
        for kwargs in (dict(binding=KEY[:-1]+("other",)), dict(source="other"),
                       dict(available_ns=3), dict(available_ns=4), dict(complete=False),
                       dict(available_ns=0), dict(trace="tmp"), dict(same_revision=1),
                       dict(recorded_ns=False), dict(windows=((2, 3),)),
                       dict(history=((A[0], True), A, B))):
            self.assertEqual(predict(replace(H, **kwargs))["path_status"], "unavailable")
        self.assertEqual(predict(None)["path_status"], "unavailable")
        self.assertEqual(predict(frame=replace(F, binding=()))["path_status"], "unavailable")
        self.assertEqual(create(policy=P).decide(31, selection=F, choice_path=H)["path_status"],
                         "unavailable")
        with self.assertRaises(ValueError):
            create(policy=replace(P, path_source="CHOOSER"))
        with self.assertRaises(ValueError):
            create().decide(6, selection=F, choice_path=H)

    def test_malformed(self):
        for seq, windows in [((), ()), ((A,), ((1, 1),)), ((A,), ((0, 0),)), ((1,), ()),
                             (((A[0], 2),), ()), ((A, B), ((True, 1),)), ((A,)*257, ())]:
            with self.assertRaises(ValueError):
                feasible(seq, windows, -2, 1)
