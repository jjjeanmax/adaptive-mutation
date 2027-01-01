import unittest
from phase_recredit459b import project,decide


class Credit(unittest.TestCase):
    def test_existing_or_rolled_back(self):
        self.assertEqual(project(6,(6,33,(33,71),())),(33,False))
        self.assertEqual(project(6,(6,33,(33,71),(33,))),(None,False))
        self.assertEqual(project(6,(6,71,(33,71),(33,))),(71,True))

    def test_bad_evidence(self):
        for s in (None,(5,33,(33,71),()),(6,72,(33,71),()),(6,33,(33,33),()),
                  (6,33,(33,71),(33,71)),(6,33,(33,71),(32,))):
            self.assertIsNone(project(6,s))

    def test_complete_domain(self):
        for job in (33,71):
            for used in ((),(33,),(71,)):
                args = 33,job,6,(6,job,(33,71),used),32
                self.assertEqual(decide('dynamic',*args)[0],decide('direct',*args)[0])
                self.assertEqual(decide('dynamic',*args),decide('combined',*args))

    def test_phase_only_breaks_ties(self):
        for q in (1,32,63):
            self.assertEqual(decide('combined',33,71,6,None,q),(q==32,None))
            self.assertEqual(decide('dynamic',33,71,6,None,q),(True,None))
            self.assertEqual(decide('route',33,71,6,None,q),(True,None))
