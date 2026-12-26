"""Check both simultaneous reads against non-overlap and actual completion."""
from hashlib import sha256
from random import Random
import unittest

import score190 as s
from test_score189 import synthetic_group


class Order(unittest.TestCase):
    def setUp(self):
        self.items,self.order,self.arms=synthetic_group()
        for k in (2,3):
            self.arms[k][0][1][0][9]=3000

    def verify(self):
        issued={k:sha256() for k in s.LIVE}
        self.assertEqual(s.verify_group(Random(7),self.order,self.arms,
                                        self.items,5,6,256,issued),(10,16))

    def test_interleaving(self):
        self.verify()

    def test_cannot_close_early_or_out_of_order(self):
        for k in (2,3):
            for bad in (2900,3200):
                self.setUp()
                self.arms[k][0][1][0][9]=bad
                with self.assertRaises(ValueError):
                    self.verify()

    def test_must_consume_first_before_second(self):
        self.arms[3][0][1][1][0]=1700
        with self.assertRaises(ValueError):
            self.verify()

    def test_serial_controls_stay_serial(self):
        for k in (0,1,4):
            self.setUp()
            self.arms[k][0][1][0][9]=3000
            with self.assertRaises(ValueError):
                self.verify()

    def test_reject_crossed_answers(self):
        self.arms[3][0][1][1][10]=1
        with self.assertRaises(ValueError):
            self.verify()
