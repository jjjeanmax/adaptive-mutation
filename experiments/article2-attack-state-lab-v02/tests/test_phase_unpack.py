"""One admission and one answer per complete group of passive observations."""
import unittest
from phase_request_at_service import AtService, encode, acknowledge, FIELD, MAX
from phase_request_unpack import Joined, decode
from phase_request_series import Query, Intake, Link
from test_phase_request_recurrence import fitted


def code(n):
    return f'{n:032x}'


def call(n, key=1):
    return Intake(Query(code(n), code(key), n % 2, ('GET', 'POST')[n % 2]), n % 3)


class TestJoined(unittest.TestCase):
    def test_histories_rotate_and_agree(self):
        old, new = AtService(fitted()), Joined(fitted())
        for gen, items in enumerate(((call(1), call(2)), (call(3),),
                                     (call(4, 2), call(5, 2)), (call(6, 2),)), 1):
            data = encode(items)
            self.assertEqual(items, decode(data))
            self.assertEqual(old.begin(gen, gen, items), new.read(gen, gen, data))
            self.assertEqual(old.receiver.pending, new.receiver.pending)
            links = tuple(Link(item.query.request, code(1 if gen==1 else 2)) for item in items)
            receipt = acknowledge(gen, links)
            old.finish(receipt)
            new.finish(receipt)
            self.assertEqual(old.receiver.paths, new.receiver.paths)

    def test_body_validation_is_shared(self):
        body = encode((call(1),))
        for bad in (b'', body[1:], bytearray(body), body * 4097, body[:-1]+b'\x02',
                    b'G'+body[1:], body[:32]+b'\xff'+body[33:]):
            with self.assertRaises(ValueError):
                decode(bad)
            with self.assertRaises(ValueError):
                Joined(fitted()).read(1, 0, bad)
        edge = FIELD.pack(b'a'*32, b'0'*32, MAX, MAX, 1)
        self.assertEqual(encode(decode(edge)), edge)

    def test_late_error_commits_nothing(self):
        for bad in (encode((call(1),call(1))), encode((call(1),call(2),call(3))),
                    encode((call(1),call(2)))[:-1]+b'\xff'):
            new = Joined(fitted())
            with self.assertRaises(ValueError):
                new.read(1, 0, bad)
            self.assertIsNone(new.receiver.pending)
            self.assertFalse(new.receiver.seen)
            with self.assertRaises(ValueError):
                new.read(2, 1, encode((call(4),)))

    def test_expired_key_duplicate_or_wrong_order(self):
        for gen, tick, item in ((2,1,call(2)), (2,1,call(1,2)), (1,1,call(2,2)),
                                (2,0,call(2,2)), (2,True,call(2,2)), (MAX+1,1,call(2,2))):
            new = Joined(fitted())
            new.read(1, 0, encode((call(1),)))
            new.finish(acknowledge(1, (Link(code(1), code(2)),)))
            with self.assertRaises(ValueError):
                new.read(gen, tick, encode((item,)))

    def test_pending_and_bounds(self):
        new = Joined(fitted())
        new.read(1, 0, encode((call(1),)))
        with self.assertRaises(ValueError):
            new.read(2, 1, encode((call(2),)))
        new = Joined(fitted())
        new.receiver.seen = set(range(65535))
        with self.assertRaises(ValueError):
            new.read(1, 0, encode((call(1),call(2))))
