from multiprocessing import get_context
import unittest

from phase_request_numeric_launch import NumericLaunch


def consume(link, conn):
    conn.send(link.receive(2))
    conn.send(link.receive(5))
    conn.close()


class LaunchTests(unittest.TestCase):
    def setUp(self):
        self.ctx = get_context('spawn')
        self.link = NumericLaunch(self.ctx)

    def test_one_outstanding_and_validation(self):
        for args in ((1,0,False),(0,0,1),(1,-1,1),(1,3,4097)):
            with self.assertRaises(ValueError):
                self.link.send(*args)
        self.link.send(2,20,1)
        with self.assertRaises(ValueError):
            self.link.send(3,30,1)
        with self.assertRaises(ValueError):
            self.link.acknowledge(True)
        with self.assertRaises(ValueError):
            self.link.acknowledge(1)
        self.link.acknowledge(2)
        for args in ((2,30,1),(4,19,1)):
            with self.assertRaises(ValueError):
                self.link.send(*args)

    def test_missing_header_and_mismatch(self):
        with self.assertRaises(TimeoutError):
            self.link.receive(4,timeout=0)
        self.link.send(4,1,1)
        with self.assertRaises(ValueError):
            self.link.receive(5,timeout=0)

    def test_process_round_trip_and_skipped_sequence(self):
        parent,child = self.ctx.Pipe()
        worker = self.ctx.Process(target=consume,args=(self.link,child))
        worker.start()
        child.close()
        try:
            for header in ((2,7,3),(5,8,1)):
                self.link.send(*header)
                self.assertTrue(parent.poll(15))
                answer = parent.recv()
                self.assertEqual(answer,header)
                self.link.acknowledge(answer[0])
        finally:
            parent.close()
            worker.join(10)
            if worker.is_alive():
                worker.terminate()
                worker.join(5)
        self.assertEqual(worker.exitcode,0)


if __name__=='__main__':
    unittest.main()
