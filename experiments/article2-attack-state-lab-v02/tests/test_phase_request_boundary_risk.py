import json
from pathlib import Path
from random import Random
import unittest

from phase_request_boundary_risk import (BoundaryModel, DispatchModel, live_key,
                                         key_at, lookup, validate, ALL)
from phase_request_handler_history import signature, COUNT

HERE = Path(__file__).resolve().parents[3]/'analyses/article_chain_20261221'
MODEL = json.loads((HERE/'model222.json').read_bytes())
RISK = json.loads((HERE/'risk229.json').read_bytes())


class BoundaryTests(unittest.TestCase):
    def test_lookup(self):
        self.assertEqual(lookup({(1,1):(25,3),(1,1,1):(50,7)},(1,1,1,2)),(50,7))
        self.assertEqual(lookup({(1,1):(25,3)},(1,1,1,2)),(25,3))
        self.assertEqual(lookup({},(4,1)),(0,4))

    def test_validation(self):
        row = [[1,1],25,3]
        for rows in ([row,row],[[[1,1],25,2]],[[[3,1],25,3]],
                     [[[1,COUNT],10,3]],[[[1,1],-1,3]],[[[1,1],100,1]]):
            with self.assertRaises(ValueError):
                validate(dict(RISK,rows=rows))
        with self.assertRaises(ValueError):
            validate(dict(RISK,cuts=[0]*6))

    def test_exact_risk_and_monotonicity(self):
        r = Random(229)
        base = DispatchModel(MODEL)
        obs = BoundaryModel(MODEL,RISK)
        cuts,table = validate(RISK)
        edited = 0
        for i in range(5000):
            history = tuple((r.randrange(2),r.randrange(3),r.randrange(COUNT*2))
                            for _ in range(i%49))
            v,s,k = r.randrange(2),r.randrange(2),r.randrange(COUNT)
            args = history,('GET','POST')[v],s,k
            bit,second = base.infer(*args)
            old = key_at(signature(*args),bit)
            self.assertEqual(live_key(bit,history,v,s,k),old)
            p,expanded = lookup(table,old)
            new = expanded if bit!=ALL and p>=cuts[bit.bit_length()-1] else bit
            self.assertEqual(obs.infer(*args),(new,second))
            self.assertEqual(new&bit,bit)
            edited += new!=bit
        self.assertGreater(edited,0)
        self.assertEqual(obs.infer(None,'GET',0,1),(ALL,ALL))
        self.assertEqual(obs.infer((),'POST',0,0),(ALL,ALL))
