from copy import deepcopy
import sqlite3
import unittest

from test_choice import packet
from paired_guest import run_pair, select, service
from paired import estimate, WEIGHTS


def trace(block=1):
    x = packet()
    db = sqlite3.connect(':memory:')
    try:
        db.execute('CREATE TABLE ops(op TEXT,session TEXT,version INTEGER,task TEXT,proof TEXT)')
        p = dict(condition=block,weights=WEIGHTS[:2],modes=[3,3])
        views = run_pair(db,x[2]['request'],p)['views']
        x[2]['reply']['views'] = views
        x[3]['reply']['views'] = deepcopy(views[::-1] if block==6 else views)
    finally:
        db.close()
    return x


class Paired(unittest.TestCase):
    def test_paired(self):
        for c in (1,5,6):
            x = trace(c)
            decisions = estimate(*x)
            self.assertEqual([o['phases']['full'] for o in decisions],
                             [['q0','q3'] if c==5 else ['q0'],['q3']])
            self.assertTrue(all(o['phases']['one']==['q0','q3'] for o in decisions))
            if c==6:
                self.assertFalse(any(o['valid'] for o in estimate(*x,by_key=False)))

    def test_wrong_task(self):
        for field in ('op','task'):
            for channel in (2,3):
                x = trace()
                views = x[channel]['reply']['views']
                views[0][field] = views[1][field]
                self.assertTrue(all(not o['valid'] for o in estimate(*x)))

    def test_either_view_inconsistent(self):
        for channel in (2,3):
            x = trace()
            x[channel]['reply']['views'][1]['samples'][3][1] ^= 1
            self.assertFalse(any(o['valid'] for o in estimate(*x)))

    def test_response_drives_choice(self):
        for k in range(1,6):
            for target in (0,1):
                for w in WEIGHTS:
                    for bits in [(0,0),(0,1),(1,0),(1,1)]:
                        response = service(k,bits)
                        self.assertEqual(response[1:],list(bits))
                        self.assertEqual(select(target,w,response), target^int(any(a*b for a,b in zip(w,bits))))
                        self.assertEqual(service(k,bits,100),response)
