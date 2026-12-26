import unittest

import live211b as m
from score208b import ledger


class ServiceTests(unittest.TestCase):
    def test_header_matches_receiver_schedule(self):
        args = (8,4,0,24,2,100,106,108)
        packet = m.HEAD.pack(*args)
        self.assertEqual(m.binding(packet,*args[:5]),args[5:])
        for i in range(5):
            wrong = list(args[:5])
            wrong[i] += 1
            with self.assertRaises(ValueError):
                m.binding(packet,*wrong)
        for bad in (packet[:-1],packet+b'1',m.HEAD.pack(*args[:7],105)):
            with self.assertRaises(ValueError):
                m.binding(bad,*args[:5])

    def test_buckets(self):
        masks = [16,17,1,16]
        body = b''.join(m.BODY.pack(*range(i+1,i+1+m.SIZE)) for i in range(len(masks)))
        rows = {str(k):[0,0] for k in masks}
        targets = [rows[str(k)] for k in masks]
        m.verify_data(body,targets)
        self.assertEqual(rows,ledger(masks,m.SIZE))
        with self.assertRaises(ValueError):
            m.verify_data(body[1:],targets)

    def test_table_is_reconstructed(self):
        table,jobs = m.load()
        self.assertEqual(len(jobs),648)
        self.assertTrue(any(row.ordinary for row in table.values()))


if __name__=='__main__':
    unittest.main()
