"""Local build and exact comparison to the plain Python inference implementation."""
from ctypes import CDLL, POINTER, c_double, c_int, c_int32
from itertools import accumulate
from math import exp, isfinite
from pathlib import Path
import json
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs308 as x
from phase_gaps import GapModel
from phase_lane_forecast import CUTOFF

VENV = x.HERE.parents[1]/'.venv'
OUT = VENV/'local308'
LIB = OUT/('tree308.dll' if sys.platform=='win32' else 'tree308.so')


def build():
    OUT.mkdir(exist_ok=True)
    cc = [str(VENV/'tools143'/'ziglang'/'zig.exe'),'cc'] if sys.platform=='win32' else ['cc','-fPIC']
    subprocess.run([*cc,'-O3','-std=c11','-shared',str(x.HERE/'dispatch308.c'),
                    '-o',str(LIB)],cwd=OUT,check=True)
    print(x.sha(LIB))


class Fast:
    def __init__(self, weights):
        self.ref = m = GapModel(weights)
        d = c_double
        self.f = CDLL(str(LIB)).accumulate
        self.f.argtypes = [POINTER(d), POINTER(c_int32), c_int, POINTER(d), c_int, POINTER(d)]
        self.f.restype = c_int
        self.idx = (c_int32*481)(0,*accumulate(map(len,m.trees)))
        self.nodes = (d*(5*self.idx[-1]))(*(a for tr in m.trees for row in tr for a in row))
        self.vector = d*m.columns

    def predict(self, feature, verify=False):
        if feature is None:
            return 6,0
        m = self.ref
        x.check(len(feature)==m.columns and all(map(isfinite,feature)))
        score = (c_double*6)(*m.bias)
        x.check(self.f(self.nodes,self.idx,self.idx[-1],self.vector(*feature),m.columns,score)==0)
        z = list(score)
        u = max(z)
        a = [exp((v-u)/m.temp) for v in z]
        total = sum(a)
        if verify:
            x.check(tuple(v/total for v in a)==m.score(feature,'observed').probabilities)
        confidence = round(10000*(1/total))
        return z.index(u) if confidence>=CUTOFF else 6,confidence


def load():
    obj = json.loads(x.WEIGHTS.read_bytes())
    x.check(all(x.sha(x.HERE/n)==h for n,h in obj['files'].items()))
    return [Fast(obj['models'][k]['weights']) for k in ('clock','call')]


if __name__=='__main__':
    build()
    models = load()
    checked = 0
    for r in x.corpus(Path(sys.argv[1]),'validation')[:3]:
        lanes = [x.Dispatch(),x.Dispatch()]
        for e,_ in x.queries(r,'both'):
            f = x.step(lanes,e)
            if f:
                models[e[2]].predict(f,True)
                checked += 1
    print('checked',checked)
