import unittest

from phase_request_common_window import Call, Result, Seen, OPEN, CATALOG
from phase_request_recovery_consistency import ConsistentWindow


class EarlierEvidence(unittest.TestCase):
    def replay(self, prefix=(), changed=False):
        obs = ConsistentWindow()
        keys = ['a','b']
        seen = ()
        seq = list(prefix)+[(0,OPEN,401),(1,OPEN,401),(0,OPEN,200),(1,OPEN,200)]
        for t,(lane,kind,z) in enumerate(seq,1):
            token = str(t)
            q = Call(token,keys[lane],'POST' if kind==OPEN else 'GET',0,kind)
            obs.issue(8,t*10,q,seen,changed=changed and t==len(prefix)+1)
            opened = kind==OPEN and z==200
            if opened:
                keys[lane] = token+'k'
            obs.close(Result(token,keys[lane],z,False),opened if kind==OPEN else None,True)
            seen = (Seen(token,keys[lane],t*10+1),)
        return obs.issue(8,10*(len(seq)+1),Call('next',keys[0],'GET',0,CATALOG),seen)

    def test_ordinary(self):
        self.assertEqual(self.replay(),(8,9,9,9,9,9))

    def test_repeated_recovery(self):
        self.assertEqual(self.replay([(0,OPEN,401),(1,OPEN,200)]),(8,9,8,9,8,8))

    def test_prior_denial(self):
        self.assertEqual(self.replay([(0,CATALOG,401)]),(8,9,9,8,8,8))

    def test_missing(self):
        self.assertEqual(self.replay([(0,CATALOG,None)]),(8,9,9,9,9,8))

    def test_other_task(self):
        self.assertEqual(self.replay([(1,CATALOG,401)]),(8,9,9,9,9,9))

    def test_access_after_denial(self):
        self.assertEqual(self.replay([(0,CATALOG,401),(0,CATALOG,200)]),(8,9,9,9,9,9))

    def test_reset(self):
        self.assertEqual(self.replay([(0,CATALOG,401),(0,OPEN,401),(1,OPEN,200)],True),
                         (8,9,9,9,9,9))


if __name__ == '__main__':
    unittest.main()
