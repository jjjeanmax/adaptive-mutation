import unittest

from phase_catalogue_prefix import (CataloguePrefix, Call, Result, resolve, CATALOG, OPEN,
                                    DESCRIBE, GAP, ALL, PROBE, READING)


class Constant:
    def __init__(self,y):
        self.y = y

    def infer(self,*args):
        return self.y,self.y


class Study(unittest.TestCase):
    def setUp(self):
        self.model = CataloguePrefix(Constant(READING))
        self.line = 'a'
        self.i = 0

    def step(self, t, item=None, code=200, *, opening=False, kind=CATALOG, change=False,
             verified=True, rotate=None, joined=False):
        self.i += 1
        q = Call(str(self.i),self.line,'POST' if opening else 'GET',0,OPEN if opening else kind)
        v = self.model.begin(t,q,item,changed=change)
        if rotate:
            self.line = rotate
        self.model.close(Result(q.token,self.line,code,joined),code==200 if opening else None,
                         checked=verified and opening)
        return v

    def prefix(self, verified=True):
        self.step(0,code=401,opening=True,verified=verified)
        self.step(1,opening=True,rotate='b')
        self.assertEqual(self.step(2,'x'),0)

    def test_denial_then_another(self):
        self.assertEqual(self.step(0,'x',401),0)
        self.assertEqual(self.step(1,'x',401),0)
        self.assertEqual(self.step(2,'y'),PROBE)
        self.assertEqual(self.step(3,kind=DESCRIBE),PROBE)
        self.assertEqual(self.step(4,kind=0),0)
        self.assertEqual(self.step(5,'z'),0)

    def test_status_not_known_for_current(self):
        for status in (None,200,401,404):
            self.setUp()
            self.step(5,'first',401)
            self.assertEqual(self.step(6,'other',status),PROBE)

    def test_incomplete_registration(self):
        self.prefix(verified=False)
        self.assertEqual(self.step(3,'y'),0)

    def test_verified_sequence(self):
        self.prefix()
        self.assertEqual(self.step(3,'y'),READING)
        self.assertEqual(self.step(4,'z',401),READING)
        self.assertEqual(self.step(5,'z'),0)

    def test_latest_path_only_compared_for_equality(self):
        self.prefix()
        self.assertEqual(self.step(3,'x'),0)
        self.assertEqual(self.step(4,'new'),READING)

    def test_same_tick_is_not_confirmation(self):
        self.prefix()
        self.assertEqual(self.step(2,'y'),0)
        self.assertEqual(self.step(3,'w'),0)

    def test_no_transfer_to_other_line(self):
        self.prefix()
        self.line = 'c'
        self.assertEqual(self.step(3,'y'),0)
        self.line = 'b'
        self.assertEqual(self.step(4,'y'),READING)

    def test_gap_and_configuration(self):
        self.prefix()
        self.assertEqual(self.step(GAP+3,'y'),0)
        self.setUp()
        self.prefix()
        self.assertEqual(self.step(3,'y',change=True),0)

    def test_invalid_key_or_type(self):
        with self.assertRaises(ValueError):
            self.step(0,'item',kind=0)
        self.prefix()
        self.line = 'a'
        with self.assertRaises(ValueError):
            self.step(3,'z')

    def test_never_prune_a_partial_set(self):
        for v in range(1,ALL):
            for flag in (0,PROBE,READING):
                self.assertEqual(resolve(v,PROBE,flag),v)
        self.assertEqual(resolve(ALL,ALL,PROBE),ALL)
        self.assertEqual(resolve(ALL,PROBE,PROBE),PROBE)
        self.assertEqual(resolve(ALL,ALL,READING),READING)
        for bits in (False,-1,64):
            with self.assertRaises(ValueError):
                resolve(bits,1,READING)

    def test_tree_can_disagree(self):
        self.model = CataloguePrefix(Constant(25))
        self.prefix()
        self.assertEqual(self.step(3,'y'),0)

    def test_missing_shape(self):
        self.prefix()
        self.assertEqual(self.step(3),0)
        self.assertEqual(self.step(4,'new'),0)
