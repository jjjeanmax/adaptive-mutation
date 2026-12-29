import unittest

from phase_registry_next_action import (Past, APPROVE, DEPLOY, STATUS, CURRENT,
                                        features, pattern, train, predict)


class RegistryTest(unittest.TestCase):
    def setUp(self):
        self.past = Past(STATUS,1,1,2,2)
        self.model = train([(pattern(()),0),(pattern([STATUS]),1)])

    def test_strict_order(self):
        for t,s in ((2,3),(3,2),(1,1)):
            self.assertEqual(features([self.past],t,s),())
        self.assertEqual(features([self.past],3,3),(STATUS,))
        self.assertEqual(features([Past(STATUS,1,2,3,2)],4,4),())
        self.assertEqual(features([Past(STATUS,1,1,None,None)],4,4),())

    def test_projection(self):
        self.assertEqual(pattern([CURRENT,DEPLOY,APPROVE,STATUS]),(1,1,1,-1))
        self.assertEqual(pattern([APPROVE,DEPLOY]),(0,0,0,1))
        self.assertEqual(features([Past('other',1,1,2,2)],4,4),())

    def test_no_postfix(self):
        before = predict([self.past],3,3,self.model)
        self.assertEqual(before,predict([self.past,Past(DEPLOY,3,3,4,4)],3,3,self.model))
        self.assertEqual(before[-1],3)
        self.assertEqual(predict([],3,3,self.model)[-1],1)
        self.assertEqual(before[1],(0.5,1.0,2/3,2/3,2/3))

    def test_last_backoff(self):
        p,s,m = predict([self.past,Past(DEPLOY,3,3,4,4)],5,5,self.model)
        self.assertEqual(s[-1],s[-2])
        self.assertEqual(m,3)

    def test_missing_classes(self):
        for rows in ([],[(pattern([]),0)],[(pattern([]),2)]):
            with self.assertRaises(ValueError):
                train(rows)
        with self.assertRaises(ValueError):
            features([self.past,self.past],3,3)
