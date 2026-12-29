import unittest

from phase_request_single_extension import (
    Call, EXPANDED, GAP, Prediction, Result, SURVEY, Seen, SingleExtension,
)


class TestExtension(unittest.TestCase):
    def setUp(self):
        self.model = SingleExtension()
        self.request = Call('a', 'session', 'GET', 1, 2)
        self.result = Result('a', 'session', 200, False)
        self.ack = Seen('a', 'session', 1)

    def start(self, result=None, mask=SURVEY, request=None):
        self.model.issue(mask, 1, request or self.request)
        self.model.close(result or self.result)

    def follow(self, token='b', time=2, ack=None, changed=False, mask=EXPANDED, **fields):
        return self.model.issue(mask, time, self.request._replace(token=token, **fields),
                                (self.ack,) if ack is None else ack, changed=changed)

    def test_once_never_uses_its_own_prediction(self):
        self.start()
        self.assertEqual(self.follow(), Prediction(25, 8, 8))
        self.model.close(self.result._replace(token='b'))
        self.assertEqual(self.follow('c', 3, (Seen('b', 'session', 2),)), Prediction(25, 25, 8))

    def test_line_scope(self):
        self.start()
        self.follow(before='other')
        self.model.close(Result('b', 'other', 200, False))
        self.assertEqual(self.follow('c', 3, ()), (25, 8, 8))

    def test_wrong_or_missing_evidence(self):
        for kwargs in ({'ack': ()}, {'kind': 0}, {'method': 'POST'}, {'service': 2},
                       {'time': GAP+2}, {'changed': True}, {'token': 'a'}):
            with self.subTest(kwargs=kwargs):
                self.model = SingleExtension()
                self.start()
                self.assertEqual(self.follow(**kwargs), (25, 25, 25))

    def test_last_permitted_tick(self):
        self.start()
        self.assertEqual(self.follow(time=GAP+1), (25, 8, 8))

    def test_bad_receipts_stop_refinements(self):
        for ack in ((self.ack, self.ack), (Seen('a', 'other', 1),),
                    (Seen('a', 'session', 0),), (Seen('a', 'session', 2),)):
            self.model = SingleExtension()
            self.start()
            self.assertEqual(self.follow(ack=ack), (25, 25, 25))
            self.assertTrue(self.model.stopped)

    def test_hidden_or_changed_result(self):
        for changes in (dict(status=None), dict(status=401), dict(joined=True), dict(after='new')):
            self.model = SingleExtension()
            self.start(result=self.result._replace(**changes))
            self.assertEqual(self.follow(), (25, 25, 25))

    def test_tied_line_loses_both(self):
        self.start()
        self.follow(time=1, ack=(), mask=8)
        self.model.close(self.result._replace(token='b'))
        self.assertEqual(self.follow('c', 2, (Seen('b', 'session', 1),)), (25, 25, 25))

    def test_only_exact_expansion(self):
        for mask in range(1, 64):
            self.model = SingleExtension()
            self.start()
            out = self.follow(mask=mask)
            self.assertEqual(out.once, 8 if mask == 25 else mask)

    def test_unrelated_singleton(self):
        self.start(mask=1)
        self.assertEqual(self.follow(), (25, 25, 25))

    def test_incorrect_result_binding(self):
        self.start(result=self.result._replace(token='b'))
        self.assertTrue(self.model.stopped)
        self.assertEqual(self.follow(), (25, 25, 25))
