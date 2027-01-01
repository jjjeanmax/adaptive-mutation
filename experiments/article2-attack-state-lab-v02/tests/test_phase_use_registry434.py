import unittest
from phase_use_registry434 import Registry


class TestUseRegistry(unittest.TestCase):
    def setUp(self):
        descriptor = ((True,False,False),((1,1),(1,-1)),((1,1),))
        self.reg = Registry(('r',),lambda text:descriptor)

    def test_exact_key(self):
        self.assertEqual(self.reg.lookup((3,4),2,(2,3,4,'r')),(4,1))

    def test_no_aliases_or_fallback(self):
        for record in ((1,3,4,'r'),(2,4,3,'r'),(2,3,4,'r '),(2,3,4,b'r'),
                       (2,3,4.0,'r'),None,(),(2,3,4,'rr')):
            self.assertEqual(self.reg.lookup((3,4),2,record),(63,63))

    def test_invalid_key(self):
        for k in [((1,1),1),((0,2),3),((True,2),3),((3,4),False)]:
            self.assertEqual(self.reg.lookup(*k,(k[1],*k[0],'r')),(63,63))
