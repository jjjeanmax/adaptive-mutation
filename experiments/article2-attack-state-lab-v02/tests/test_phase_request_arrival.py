"""Passive prefix tests. No reference labels, actors or network clients."""
import unittest

from phase_request_arrival import Arrival
from phase_request_handler_history import CATALOG, FORWARD, OPEN, UNKNOWN
from phase_request_two_lines import GAP
from phase_request_worker_history import Call, Result, Seen

OPENING = Call('open', 'x', 'POST', 1, OPEN)
QUERY = Call('read', 'y', 'GET', 1, CATALOG)
FORWARDING = Call('forward', 'y', 'POST', 1, FORWARD)
EMPTY = (63, 63, 63)


class Model:
    def __init__(self, value=1):
        self.value = value
        self.inputs = []

    def infer(self, history, method, service, kind):
        self.inputs.append((history, method, service, kind))
        return self.value, self.value


def initial(model=None, *, status=200, opening=OPENING, after='y'):
    observer = Arrival(model or Model())
    first = observer.begin(10, opening)
    if first != EMPTY:
        raise AssertionError('first call has no history')
    proof = observer.close(Result(opening.token, after, status, False))
    return observer, proof


class OpeningProof(unittest.TestCase):
    def test_scoped_receipt(self):
        obs, proof = initial()
        self.assertIsNotNone(proof)
        answer = obs.begin(10, QUERY, proof=proof)
        self.assertEqual((answer.current, answer.safe, answer.plain), (1, 1, 63))
        obs.close(Result('read', 'y', 200, False))
        repeat = obs.begin(10, QUERY._replace(token='next'), proof=proof)
        self.assertEqual(repeat, EMPTY)
        self.assertEqual(answer, (1, 1, 63))

    def test_wrong_recipient_kind_and_time(self):
        for q in (QUERY._replace(service=2), QUERY._replace(kind=UNKNOWN), FORWARDING):
            obs, proof = initial()
            self.assertEqual(obs.begin(10, q, proof=proof), EMPTY)
        foreign = initial()[1]
        for wrong in (None, object(), foreign):
            obs, _ = initial()
            self.assertEqual(obs.begin(10, QUERY, proof=wrong), EMPTY)
        obs, proof = initial()
        self.assertEqual(obs.begin(11, QUERY, proof=proof), EMPTY)
        obs, proof = initial()
        self.assertEqual(obs.begin(11, QUERY, (Seen('open','y',10),), proof=proof),
                         (1, 1, 1))

    def test_no_recovery_from_invalid_opening(self):
        for kwargs in (dict(status=401), dict(status=None),
                       dict(opening=OPENING._replace(kind=UNKNOWN)),
                       dict(opening=OPENING._replace(before='y'))):
            obs, proof = initial(**kwargs)
            self.assertEqual(obs.begin(10, QUERY, proof=proof), EMPTY)


    def test_strict_tree_vote_and_disagreement(self):
        class Split:
            def __init__(self, conservative):
                self.conservative = conservative

            def infer(self, *args):
                return 1, self.conservative

        for fixed, expected in ((8, (8, 8, 63)), (9, EMPTY), (63, EMPTY)):
            obs, proof = initial(Split(fixed))
            self.assertEqual(obs.begin(10, QUERY, proof=proof), expected)
        obs = Arrival(Model(1))
        obs.begin(10, OPENING)
        proof = obs.close(Result('open', 'y', 200, False), witness=False)
        self.assertIsNone(proof)
        self.assertEqual(obs.begin(10, QUERY, proof=proof), EMPTY)

    def test_receipt_is_per_line_and_expires_on_its_next_request(self):
        obs, proof = initial()
        other = QUERY._replace(token='other', before='z')
        self.assertEqual(obs.begin(10, other, proof=proof), EMPTY)
        obs.close(Result('other', 'z', 200, False))
        self.assertEqual(obs.begin(10, QUERY, proof=proof), (1, 1, 63))
        obs, proof = initial()
        self.assertEqual(obs.begin(10, FORWARDING, proof=proof), EMPTY)
        obs.close(Result('forward', 'y', 200, False))
        self.assertEqual(obs.begin(10, QUERY, proof=proof), EMPTY)


class Prefix(unittest.TestCase):
    def test_mixed_group_can_remove_span_only_for_later_arrivals(self):
        obs = Arrival(Model(8))
        for t in (0, 10, 20, 30):
            token = f'p{t}'
            q = FORWARDING._replace(token=token)
            seen = (Seen('p0', 'y', 0),) if t == 10 else ()
            obs.begin(t, q, seen)
            obs.close(Result(token, 'y', 401, False))
        obs.begin(40, QUERY)
        obs.close(Result('read','y',200,False))
        # Previous span is 30. A homogeneous prefix of age 27 reaches the
        # exact 90% boundary. A subsequent POST suppresses that extension.
        first = obs.begin(67, QUERY._replace(token='first'))
        self.assertEqual(first.current, 25)
        obs.close(Result('first','y',200,False))
        later = obs.begin(67, FORWARDING)
        self.assertEqual(later.current, 8)
        self.assertEqual(first.current, 25)
        self.assertEqual(first.safe & later.current, 8)

    def test_unfinished_group_is_not_history(self):
        model = Model(8)
        obs, _ = initial(model)
        receipt = (Seen('open','y',10),)
        before = obs.begin(20, QUERY, receipt)
        self.assertEqual(before.current, 8)
        obs.close(Result('read','y',404,False))
        after = obs.begin(20, QUERY._replace(token='second'))
        self.assertEqual(after.current, 8)
        self.assertTrue(model.inputs)
        self.assertTrue(all(len(item[0])==1 for item in model.inputs))
        obs.close(Result('second','y',200,False))
        obs.begin(21, QUERY._replace(token='third'))
        self.assertEqual([x[1] for x in model.inputs[-1][0]], [1, 2, 1])
        self.assertEqual(before.current, 8)

    def test_uniqueness_may_be_lost(self):
        obs, _ = initial(Model(49))
        obs.begin(20, FORWARDING, (Seen('open','y',10),))
        obs.close(Result('forward','y',200,True))
        first = obs.begin(30, FORWARDING._replace(token='alone'))
        self.assertEqual(first.current, 16)
        self.assertEqual(first.safe, 49)
        self.assertEqual(first.plain, 16)
        obs.close(Result('alone','y',200,True))
        second = obs.begin(30, FORWARDING._replace(token='also'))
        self.assertEqual(second.current, 49)
        self.assertEqual(second.safe, 49)
        self.assertEqual(first.current, 16)

    def test_expired_or_missing_transfer(self):
        for delta, joined, status in ((GAP,True,200), (GAP+1,True,200),
                                      (1,False,200), (1,True,403)):
            obs, _ = initial(Model(49))
            obs.begin(20, FORWARDING, (Seen('open','y',10),))
            obs.close(Result('forward','y',status,joined))
            ans = obs.begin(20+delta, FORWARDING._replace(token='again'))
            self.assertEqual(ans.current, 16 if delta == GAP else 49)
            self.assertEqual(ans.safe, 49)

    def test_temporal_or_binding_failure(self):
        for at, q, receipts in ((9,QUERY,()), (11,QUERY._replace(token='open'),()),
                                (11,QUERY,(Seen('open','y',11),)),
                                (11,QUERY,(Seen('open','y',12),)),
                                (11,QUERY._replace(before='x'),())):
            obs, _ = initial()
            self.assertEqual(obs.begin(at,q,receipts), EMPTY)
            self.assertTrue(obs.broken)
            self.assertEqual(obs.begin(12, QUERY), EMPTY)

    def test_at_most_one_issue_and_receipts_only_at_group_start(self):
        obs, _ = initial()
        obs.begin(11, QUERY, (Seen('open','y',10),))
        self.assertEqual(obs.begin(11, QUERY._replace(token='next')), EMPTY)
        self.assertTrue(obs.broken)
        obs, _ = initial()
        obs.begin(11, QUERY)
        obs.close(Result('read','y',200,False))
        self.assertEqual(obs.begin(11, QUERY._replace(token='next'), (Seen('open','y',10),)),
                         EMPTY)
        self.assertTrue(obs.broken)
        obs, _ = initial()
        obs.begin(11, QUERY)
        obs.close(Result('wrong','y',200,False))
        self.assertTrue(obs.broken)
