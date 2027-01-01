import unittest

from phase_confluence464 import Job, joint, classify, choose, RULES


class Confluence(unittest.TestCase):
    def setUp(self):
        self.one=Job(35,0)
        self.join=(self.one,Job(35,0))
        self.split=(self.one,Job(46,0))

    def test_loss(self):
        for pair in [(self.one,None),(None,None)]:
            self.assertIsNone(joint(pair))
            for r in ['current','novel','plain','phase','safe']:
                self.assertEqual(choose(r,1,(True,True),1,pair,set()),(33,r=='safe'))

    def test_concurrent(self):
        self.assertTrue(joint(self.join))
        self.assertFalse(joint(self.split))
        self.assertFalse(joint((self.one,Job(35,1))))
        self.assertFalse(joint((self.one,Job(35,0,True))))
        with self.assertRaises(ValueError):
            Job(False,12)

    def test_refresh(self):
        def answer(r,h):
            return choose(r,63,(True,False),classify(joint(self.split)),self.join,h)
        self.assertEqual(answer('queued',set()),(1,False))
        self.assertEqual(answer('current',{35}),(32,True))
        self.assertEqual(answer('novel',{35}),(1,False))
        self.assertEqual(answer('phase',set()),(32,True))
        self.assertEqual(answer('plain',set()),(33,False))
        self.assertEqual(answer('prior',set()),(33,False))
        self.assertEqual(answer('novel',None),(33,False))

    def test_relabel(self):
        for rule in RULES:
            a=choose(rule,1,(False,True),1,self.join,{35})
            b=choose(rule,1,(False,True),1,(Job(8,3),Job(8,3)),{8})
            self.assertEqual(a,b)
        with self.assertRaises(ValueError):
            choose('typo',1,(True,True),1,self.join,None)


if __name__=='__main__':
    unittest.main()
