"""Receipt integrity and linear semantics for the local consumer."""
from random import Random
import unittest

from phase_request_linear_use import MAX_AGE, WIDTH, Manifest, Observation, Snapshot
from phase_request_linear_receiver import Receiver, evaluate, weights


KEY = (1, 2, 3, 4, 5, 6, 7)
ONES = (1,) * WIDTH
VALUES = tuple(range(-6, 6))
# Both intermediate expressions use extreme coefficients. They cancel in the sum.
SUM = ((0, 8, 1, -7), (0, -7, 1, 8), (12, 1, 13, 1)) + tuple(
    (12+i, 1, i, 1) for i in range(2, WIDTH))
OTHER = SUM[:-1] + ((23, 1, 11, -1),)


def frame(program=SUM, end=2*MAX_AGE):
    def manifest(name, index, data):
        return Manifest(name, index, Observation(KEY, 5, 10, end, data))
    return Snapshot(KEY, (1, 2, 3), manifest('order', 1, ONES),
                    manifest('groups', 2, (1, 2)*6), manifest('program', 3, program))


def direct(steps, x):
    # Reference computed as scalar expressions on the original input.
    slots = dict(enumerate(x))
    for k, (i, a, j, b) in enumerate(steps, WIDTH):
        slots[k] = a*slots[i] + b*slots[j]
    return slots[k]


class LinearExpressions(unittest.TestCase):
    def test_exact_cancellation(self):
        for steps, target in ((SUM, ONES), (OTHER, ONES[:-1]+(-1,)),
                              (((0, 8, 0, -8),), (0,)*WIDTH),
                              (((0, -8, 0, -8),), (-16,)+(0,)*(WIDTH-1))):
            self.assertEqual(weights(steps), target)
            expected = sum(a*b for a,b in zip(target, VALUES, strict=True))
            self.assertEqual(evaluate(steps, VALUES), expected)

    def test_independent_basis_and_values(self):
        rng = Random(258)
        basis = [tuple(int(i==j) for i in range(WIDTH)) for j in range(WIDTH)]
        for size in range(1, 33):
            steps = tuple((rng.randrange(k), rng.randint(-2, 2),
                           rng.randrange(k), rng.randint(-2, 2))
                          for k in range(WIDTH, WIDTH+size))
            self.assertEqual(weights(steps), tuple(direct(steps, x) for x in basis))
            self.assertEqual(evaluate(steps, VALUES), direct(steps, VALUES))
        chain = ((0, 1, 1, 1),) + tuple((i, 1, 11, 0) for i in range(12, 43))
        self.assertEqual(len(chain), 32)
        self.assertEqual(weights(chain), (1, 1)+(0,)*10)
        self.assertIsNone(weights(chain+((43, 1, 0, 0),)))

    def test_reject_malformed_programs(self):
        for bad in (None, (), [], list(SUM), ([0, 1, 1, 1],), ((0,1),),
                    ((-1, 1, 1, 0),), ((12, 1, 0, 1),), ((0, 0, 13, 0),),
                    ((0, 1, 1, 1), (12, 1, 13, -1)),
                    ((0, 9, 1, 1),), ((0, 1, 1, -9),)):
            self.assertIsNone(weights(bad))
        for index in range(4):
            for nonint in (True, False, 1.0, '1'):
                instruction = [0, 1, 1, 1]
                instruction[index] = nonint
                self.assertIsNone(weights((tuple(instruction),)))


class Consumer(unittest.TestCase):
    def unknown(self, answer):
        self.assertEqual((answer.order, answer.owner), (0, 0))
        self.assertEqual(answer.phases & 1, 1)

    def test_one_use(self):
        for steps, expected in ((SUM, (1, 1, 9)), (OTHER, (-1, -1, 8))):
            receiver = Receiver(frame(steps))
            ticket = receiver.offer(15, 20, 8)
            answer = receiver.take(ticket, KEY, 21)
            self.assertEqual((answer.order, answer.owner, answer.phases), expected)
            self.unknown(receiver.take(ticket, KEY, 22))

    def test_mismatched_or_invalid_documents(self):
        good = frame()
        source = good.program
        wrong = source.observation._replace(key=KEY[::-1])
        for doc in (None, source._replace(role='groups'), source._replace(revision=4),
                    source._replace(observation=wrong), frame(()).program,
                    frame(((12, 0, 0, 1),)).program):
            receiver = Receiver(good._replace(program=doc))
            self.unknown(receiver.take(receiver.offer(15, 20, 8), KEY, 21))

    def test_cancel_replace_restore(self):
        old = frame()
        for updates in ((frame(OTHER),), (frame(OTHER), old), (frame(),)):
            receiver = Receiver(old)
            ticket = receiver.offer(15, 20, 8)
            for replacement in updates:
                receiver.replace(replacement)
            self.unknown(receiver.take(ticket, KEY, 21))
        receiver = Receiver(old)
        other = Receiver(old)
        ticket = receiver.offer(15, 20, 8)
        other.offer(15, 20, 8)
        self.unknown(other.take(ticket, KEY, 21))

    def test_superseded_or_unissued_ticket(self):
        r = Receiver(frame())
        self.unknown(r.take(None, KEY, 18))
        old = r.offer(15, 20, 8)
        new = r.offer(16, 21, 8)
        self.unknown(r.take(old, KEY, 22))
        self.unknown(r.take(new, KEY, 23))

    def test_numeric_consumer_and_large_coefficients(self):
        r = Receiver(frame())
        self.assertEqual(r.compute(VALUES), sum(VALUES))
        r.replace(frame(OTHER))
        self.assertEqual(r.compute(VALUES), sum(VALUES) - 2*VALUES[-1])
        large = ((0, 8, 0, 8),) + tuple((i, 8, i, 8) for i in range(12, 19))
        self.assertEqual(weights(large)[0], 2**32)
        r.replace(frame(large))
        self.unknown(r.take(r.offer(15, 20, 8), KEY, 21))
        r.replace(frame(large + ((19, 1, 19, -1),)))
        self.assertEqual(r.compute(VALUES), 0)
        answer = r.take(r.offer(15, 20, 8), KEY, 21)
        self.assertEqual((answer.order, answer.owner), (-1, 1))

    def test_invalid_key_and_order(self):
        for key in (None, KEY[::-1], (True, *KEY[1:]), KEY[:-1]):
            receiver = Receiver(frame())
            self.unknown(receiver.take(receiver.offer(15, 20, 8), key, 21))
        for start, cut, now in ((15, 20, 19), (15, 20, 20), (20, 20, 21),
                                (1, 10, 11), (15, 20, 15+MAX_AGE)):
            receiver = Receiver(frame())
            self.unknown(receiver.take(receiver.offer(start, cut, 8), KEY, now))

    def test_first_expiration(self):
        for end in (55, 2*MAX_AGE):
            until = min(end, 15+MAX_AGE)
            for now in (until-1, until, until+1):
                receiver = Receiver(frame(end=end))
                answer = receiver.take(receiver.offer(15, 20, 8), KEY, now)
                if now < until:
                    self.assertEqual((answer.order, answer.owner, answer.until), (1, 1, until))
                else:
                    self.unknown(answer)
