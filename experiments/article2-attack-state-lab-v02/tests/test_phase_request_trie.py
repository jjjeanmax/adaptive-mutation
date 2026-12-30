import os
from pathlib import Path
import random
import unittest

from phase_request_boundary import Boundary
from phase_request_trie import Trie, m


class TestTrie(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import subprocess
        import tempfile
        here = Path(__file__).resolve().parents[1]
        if os.name == 'nt':
            local = os.environ.get('LAB02_TRIE_DLL')
            if not local:
                raise unittest.SkipTest('build local trie first on Windows')
            cls.lib = Path(local)
        else:
            import shutil
            if not shutil.which('cc'):
                raise unittest.SkipTest('C11 compiler required')
            tmp = tempfile.TemporaryDirectory()
            cls.addClassCleanup(tmp.cleanup)
            cls.lib = Path(tmp.name)/'trie.so'
            subprocess.run(['cc','-O2','-Wall','-Werror','-std=c11','-shared','-fPIC',
                            str(here/'phase_request_trie.c'),'-o',str(cls.lib)],check=True)

    def test_empty(self):
        s = Trie(self.lib, [], []).stream()
        self.assertEqual(s.issue('POST',None),(63,63))
        with self.assertRaises(ValueError):
            s.issue('GET',None)
        with self.assertRaises(ValueError):
            s.finish(200,confirmed=1)
        s.finish(None)
        with self.assertRaises(ValueError):
            s.finish(200)

    def test_rare_and_leaders(self):
        major = [[('R',200,1),('C',200,3)]]*65
        rare = [[('G',200,2),('C',200,0)]]
        for a,b,want in [(major+rare*2,[],(8,9)), (major+[rare[0]*2],[],(8,8)),
                         (major,rare,(9,9)),(major+rare,[],(8,8))]:
            s = Trie(self.lib, a, b).stream()
            s.issue('GET','G')
            s.finish(200)
            self.assertEqual(s.issue('GET','C'),want)

    def test_exact_cutoff_with_ties(self):
        for a,b,want in [(38,1,1),(37,2,7)]:
            data=[[('G',200,q)] for q in [0]*a+[1,2]*b]
            self.assertEqual(Trie(self.lib, data, []).stream().issue('GET','G'),(want,want))

    def test_invalid(self):
        for item in [('G',99,0),('G',200,6),('B',404,1)]:
            with self.assertRaises(ValueError):
                Trie(self.lib, [[item]], [])
        with self.assertRaises(ValueError):
            Trie(self.lib, [], []).stream().issue('POST','C')

    def test_random(self):
        r = random.Random(351)
        a,b = ([[ (r.choice(m.OPS),r.choice((200,401,404)),r.randrange(6))
                   for _ in range(60)] for _ in range(40)] for _ in range(2))
        t = Trie(self.lib,iter(a),iter(b))
        ref = Boundary(a,b)
        active = [(t.stream(),ref.stream()) for _ in range(3)]
        for j in range(2000):
            method = r.choice(('GET','POST'))
            op = r.choice(list('GDCRX' if method=='GET' else 'OHJ')+[None]*4)
            x,y = r.choice(active)
            self.assertEqual(x.issue(method,op),y.issue(method,op))
            status = r.choice([None,200,401,404])
            group = m.choices(method,op)
            closed = r.randrange(256)&group if j%2 else 0
            x.finish(status,confirmed=closed or None)
            y.finish(status,confirmed=closed or None)

    def test_mixed_group_cannot_stop_at_pure_subtree(self):
        a = [[('C',200,0),('G',200,1)]]*15 + [[('R',200,3),('D',200,4)]]*19
        t = Trie(self.lib,a,[])
        x = t.stream()
        x.issue('GET',None)
        x.finish(None,confirmed=68)
        self.assertEqual(x.issue('GET',None),(18,18))
