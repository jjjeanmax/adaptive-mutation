"""Release ordering, one-shot receipt, and recorded clock checks for 168."""
import os
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ingress168 as a
from phase_request_series import Intake, Query, Link
from score165 import classify


def event():
    return [30, 40, 50, 53, 60, 65, 68, 70, 73, 79, 8, 1]


def plain():
    return [30, None, None, None, None, 65, 68, 70, 73, 79, 0, 0]


def packet():
    name = 'b'*32
    calls = (Intake(Query('a'*32, name, 5, 'GET'), 9), a.Missing('c'*32, name))
    links = (Link('a'*32, name), Link('c'*32, name))
    return calls, links


class TestIngress(unittest.TestCase):
    def test_control_and_executor(self):
        for mode in (0, 3):
            meta = [None, 24, None, 4, 20, 90, 100, None]
            a.validate((meta, [plain()]), mode, [8])
            with self.assertRaises(ValueError):
                a.validate((meta, [event()]), mode, [8])
        meta = [28, 24, None, 4, 20, 90, 100, None]
        a.validate((meta, [event()]), 1, [8])
        for pos, bad in ((0, 23), (0, 31), (1, 21.0), (2, 39), (7, 26)):
            altered = meta.copy()
            altered[pos] = bad
            with self.assertRaises(ValueError):
                a.validate((altered, [event()]), 1, [8])

    def test_send_precedes_forecast(self):
        meta = [18, 24, 21, 4, 20, 90, 100, 19]
        a.validate((meta, [event()]), 2, [8], 17)
        for t in (None, 3, 19, 17.0, False):
            with self.assertRaises(ValueError):
                a.validate((meta, [event()]), 2, [8], t)
        for pos, bad in ((1, 31), (2, 18), (2, 91), (3, -1), (7, 17)):
            altered = meta.copy()
            altered[pos] = bad
            with self.assertRaises(ValueError):
                a.validate((altered, [event()]), 2, [8], 17)
        with self.assertRaises(ValueError):
            a.validate((meta, [event()]), 2, [4], 17)

    def test_mid_batch_publication(self):
        late = event()
        late[-2:] = [63, 0]
        second = [x+50 for x in event()[:-2]] + [8, 1]
        meta = [55, 24, 63, 4, 20, 140, 160, 60]
        a.validate((meta, [late, second]), 2, [8, 8], 22)
        self.assertEqual(classify(late, 3, plain(), plain()), (False,)*3)
        with self.assertRaises(ValueError):
            a.validate((meta, [event(), second]), 2, [8, 8], 22)
        with self.assertRaises(ValueError):
            a.validate((meta, [late, late]), 2, [8, 8], 22)
        meta[0], meta[2], meta[7] = 24, 35, 29
        with self.assertRaises(ValueError):
            a.validate((meta, [late, second]), 2, [8, 8], 22)

    def test_receipt_not_replaced_by_forecast(self):
        meta = [28, 24, 45, 4, 20, 90, 100, 36]
        for ending in ((8, 1), (63, 0)):
            row = event()
            row[-2:] = ending
            a.validate((meta, [row]), 2, [8], 9)
        row = event()
        row[1] = row[2]
        a.validate((meta, [row]), 2, [8], 9)
        self.assertFalse(any(classify(row, 3, plain(), plain())))
        second = plain()
        second[7] = event()[2]
        self.assertEqual(classify(event(), 3, plain(), second), (True, False, False))

    def test_expiry_and_unknown_are_distinct(self):
        delay = 250_000_000 - event()[2]
        meta = [28, 24, 35, 4, 20, delay + 90, delay + 100, 30]
        expired = [x+delay for x in event()[:-2]] + [63, 0]
        a.validate((meta, [expired]), 2, [63], 9)
        expired[-1] = 1
        with self.assertRaises(ValueError):
            a.validate((meta, [expired]), 2, [63], 9)
        early = event()[:-2] + [63, 1]
        a.validate((meta, [early]), 2, [63], 9)
        early[-1] = 0
        with self.assertRaises(ValueError):
            a.validate((meta, [early]), 2, [63], 9)

    def test_dispatch_before_observation_and_close_after_return(self):
        calls, links = packet()
        order = []

        def send(body):
            self.assertEqual(a.HEADER.unpack_from(body), (2, 5, 5, 1, 100, 0, 2))
            self.assertEqual(a.c.decode(body[a.HEADER.size+a.META.size:]), calls)
            order.append('send')

        def begin(tick, group, complete):
            order.append('begin')
            self.assertEqual((tick, group, complete), (1, calls, True))
            return (SimpleNamespace(chosen=8), SimpleNamespace(chosen=63))

        def publish(gen, first, opened, issued, masks):
            order.append('publish')
            self.assertEqual((gen, first, opened, issued, masks), (5, 5, 100, 118, (8, 63)))
            return 119

        def receive():
            order.append('receive')
            rows = [a.REPLY.pack(5, *(100+x for x in event()[:-2]), 8, 1),
                    a.REPLY.pack(6, *(150+x for x in event()[:-2]), 63, 1)]
            return (a.HEADER.pack(2, 5, 5, 1, 100, 120, 2)
                    + a.META.pack(124, 0) + bytes(2) + b''.join(rows))

        def finish(group):
            order.append('finish')
            self.assertEqual(group, links)
            return True

        pipe = SimpleNamespace(send_bytes=send, recv_bytes=receive)
        writer = SimpleNamespace(publish=publish)
        sender = SimpleNamespace(begin=begin, finish=finish, valid=True)
        fingerprints = [sha256(), sha256()]
        with patch.object(a, 'clock', side_effect=[100, 104, 117, 118, 121, 240, 260]):
            arm, back = a.run_group(pipe, writer, sender, 1, 2, 5, 5, 1, 1, calls, links,
                                    (8, 63), fingerprints)
        a.validate(arm, 2, (8, 63), back)
        self.assertEqual(fingerprints[0].digest(), sha256().digest())
        self.assertEqual(fingerprints[1].digest(), sha256(bytes((8, 63))).digest())
        self.assertEqual(back, 17)
        self.assertEqual(order, ['send', 'begin', 'publish', 'receive', 'finish'])

    @unittest.skipUnless(os.environ.get('LAB02_LOCAL_PROBE'), 'Windows timing DLL not configured')
    def test_actual_packet(self):
        from capture168 import observer
        calls, links = packet()
        test = observer()
        expected = tuple(v.chosen for v in test.begin(1, calls, complete=True))
        self.assertTrue(test.finish(links))
        self.assertEqual(expected[-1], 63)
        with a.pair(Path(os.environ['LAB02_LOCAL_PROBE']).resolve(strict=True)) as (pipe, writer):
            pipe.send_bytes(b'reset')
            self.assertEqual(pipe.recv_bytes(), a.FINISHED.pack(1))
            sender = observer()
            fingerprints = [sha256(), sha256()]
            for mode in range(4):
                arm, sent = a.run_group(pipe, writer, sender, 1, mode, 5+mode, 5+2*mode,
                                        1, 1, calls, links, expected, fingerprints)
                a.validate(arm, mode, expected, sent)
            self.assertEqual([h.digest() for h in fingerprints], [sha256(bytes(expected)).digest()]*2)


if __name__ == '__main__':
    unittest.main()
