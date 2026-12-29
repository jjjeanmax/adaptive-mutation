import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from phase_task_last_writer import Generation, LastWriter, Receiver, Signal

A = Generation(1,0,1)
B = Generation(1,1,1)
C = Generation(1,0,2)


class LastWriterTests(unittest.TestCase):
    def test_duplicates(self):
        channel = LastWriter(A,clock=lambda:24)
        first = channel.take_writer()
        second = os.dup(first)
        os.close(first)
        with ThreadPoolExecutor(1) as pool:
            result = pool.submit(channel.observe)
            try:
                self.assertFalse(result.done())
            finally:
                os.close(second)
            self.assertEqual(result.result(timeout=3),Signal(A,24))
        self.assertRaises(RuntimeError,channel.observe)
        self.assertRaises(RuntimeError,channel.take_writer)
        channel.close()

    def test_data_is_not_eof(self):
        channel = LastWriter(A)
        writer = channel.take_writer()
        try:
            os.write(writer,b'a')
        finally:
            os.close(writer)
        self.assertIsNone(channel.observe())

    def test_unused_end(self):
        channel = LastWriter(A)
        self.assertRaises(RuntimeError,channel.observe)
        channel.close()
        self.assertRaises(RuntimeError,channel.take_writer)

    def test_one_generation_only(self):
        c = Receiver(clock=iter(range(10,30)).__next__)
        c.install(A,assured=True)
        c.install(B,assured=True)
        before = Signal(A,11)
        self.assertEqual(c.receive(before),('withdrawn',12,13))
        self.assertFalse(c.retained(A))
        self.assertTrue(c.retained(B))
        self.assertIsNone(c.receive(before).registered)
        c.install(C,assured=True)
        self.assertIsNone(c.receive(before).registered)
        self.assertTrue(c.retained(C))
        self.assertRaises(ValueError,c.install,A,assured=True)
        self.assertIsNone(c.receive(Signal(Generation(2,0,2),14)).registered)

    def test_unknown(self):
        c = Receiver(clock=lambda:10)
        c.install(A,assured=False)
        self.assertEqual(c.receive(Signal(A,10)),('unverified',10,None))
        self.assertTrue(c.retained(A))

    def test_invalid_times(self):
        c = Receiver(clock=lambda:10)
        c.install(A,assured=True)
        for t in (9,11,True,10.0):
            self.assertEqual(c.receive(Signal(A,t)).state,'invalid_time')
        self.assertTrue(c.retained(A))
        self.assertIsNone(c.receive(None).registered)
        c = Receiver(clock=iter([10,8]).__next__)
        c.install(A,assured=True)
        self.assertRaises(RuntimeError,c.receive,Signal(A,10))

    def test_bad_key(self):
        c = Receiver()
        for bad in ((1,0,1),Generation(1,False,1),Generation(1,0,-1)):
            self.assertRaises(ValueError,LastWriter,bad)
            self.assertRaises(ValueError,c.install,bad,assured=True)
        self.assertRaises(ValueError,c.install,A,assured=1)
