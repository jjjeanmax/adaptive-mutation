from fractions import Fraction
import unittest

from phase_task_alignment import (ALIGNED, OFF_TASK, UNSURE, Dictionary,
                                  Envelope, Signals, normalize_text, tokens)


class AlignmentTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_text('  Ａbc  \tÉÉÉ  '),'abc ééé')
        self.assertEqual(tokens('abc A ab ABC'),frozenset(['abc']))

    def test_distinct_tasks_and_prior(self):
        lex = Dictionary(('apple',' ＡPPLE ','apple orange'))
        self.assertEqual(lex.size,2)
        s = lex.measure('apple',('apple orange','pear pear'),tokens('pear'))
        self.assertEqual(s,Signals(Fraction(5,6),Fraction(2,3),3,Fraction(2,6)))
        self.assertIsNone(lex.measure('apple',('pear',)).history)

    def test_absence(self):
        lex = Dictionary(('task',))
        for mandate,fields in (('',('input',)),('task',()),('task',('ab',)),
                               ('task',(None,)),('task','text')):
            self.assertEqual(lex.measure(mandate,fields),Signals())
        self.assertRaises(ValueError,Dictionary,())

    def test_one_new_unit_and_ties(self):
        def fit(n):
            return Envelope(2,((i,0,Fraction(1,2)) for i in range(n)))
        self.assertEqual(fit(18).binary(1),UNSURE)
        self.assertEqual(fit(19).binary(1),OFF_TASK)
        self.assertEqual(fit(19).binary(Fraction(1,2)),UNSURE)
        self.assertEqual(fit(19).binary(None),UNSURE)

    def test_maximum_per_unit_and_class(self):
        rows = [(i,0,0) for i in range(19)]+[(i,1,-1) for i in range(19)]
        env = Envelope(2,rows)
        self.assertEqual(env.binary(0),ALIGNED)
        self.assertEqual(env.binary(1),OFF_TASK)
        self.assertEqual(env.binary(Fraction(1,2)),UNSURE)
        self.assertEqual(Envelope(2,rows+[(0,0,1)]).binary(1),UNSURE)
        self.assertEqual(Envelope(2,[(1,0,0)]*100).binary(1),UNSURE)

    def test_six_classes_preserve_unknowns(self):
        env = Envelope(6,((i,3,1) for i in range(19)))
        self.assertEqual(env.choose((1,1,1,2,1,1)),63-8)
        self.assertEqual(env.choose((1,1,1,None,1,1)),63)
        self.assertEqual(env.choose((1,2)),63)
        self.assertRaises(ValueError,env.binary,1)

    def test_reject_inexact_calibration(self):
        for row in ((1,False,1),(None,1,2),(1,3,2),(1,0,0.1)):
            self.assertRaises(ValueError,Envelope,2,[row])
