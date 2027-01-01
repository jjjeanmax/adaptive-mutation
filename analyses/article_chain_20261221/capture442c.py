"""442B, all associations. The scoring constraint knows codes. Prediction never sees them."""
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438b import c,commit,load,seal_digest,require
from functools import lru_cache
from capture442b import setup, notice
from capture440 import sequence
from score440 import bounds, render, LEN
from phase_prepared440 import Alternatives, OPS

MODES = ('marginal','combined')
ARMS = ('bound','union')


class Prepared:
    def __init__(self, model, use_notice):
        @lru_cache(maxsize=16384)
        def prepare(history):
            past = tuple((op, code) for (op, _), code in history)
            require(all(code is None for _, code in past))
            valid = use_notice and bool(history) and history[-1][0][1]
            return tuple(model.answer(past, op, valid) for op in OPS)
        self.prepare = prepare


class Archive(Alternatives):
    def register_observation(self, code, flag):
        require(type(flag) is bool and type(self.pending) is str)
        self.pending = self.pending, flag
        return super().registered(code, True)


def trace(row,branches):
    data = []
    peak = 0
    for branch in branches:
        model = Archive(branch)
        transitions = []
        for t,i,e in sequence(row):
            if i is None:
                forecasts = ()
                edges = model.returned(c.ref.ACTORS.index(e['actor']),e['status'])
            else:
                forecasts = model.issue(c.operation(e))
                edges = model.register_observation(e['status'], notice(row,e))
            peak = max(peak,len(model.states))
            transitions.append((forecasts,edges))
        require(all(a is b is None for _,_,a,b in model.states))
        data.append(transitions)
    return data,peak


def collect(smoke):
    params = setup()[0]
    b = [Prepared(params, enabled) for enabled in (False, True)]
    pins,records = [],[]
    maximum = n = 0
    for name,_,row,rec in c.inputs(False):
        data,peak = trace(row,b)
        maximum = max(maximum,peak)
        n += len(c.calls(row))
        pins.append(seal_digest(data))
        records.append((name,zlib.compress(json.dumps(data,separators=(',',':')).encode(),1)))
        if smoke and len(pins)==5:
            break
    require(smoke or (n==204786 and len(pins)==276))
    return pins,records,dict(calls=n,peak=maximum,modes=list(MODES),arms=list(ARMS))


def score(records,pins,smoke):
    source = c.inputs(False)
    totals = {}
    for (name,data),pin in zip(records,pins,strict=True):
        src,_,row,rec = next(source)
        frames = json.loads(zlib.decompress(data))
        require(src==name and seal_digest(frames)==pin)
        for mode,transitions in zip(MODES,frames,strict=True):
            block = bounds(row,transitions)
            require(block[0][0]==block[1][0]==len(c.calls(row)))
            for key in ('total',name):
                a = totals.setdefault(key,{}).setdefault(mode,[[0]*LEN,[0]*LEN])
                for i in (0,1):
                    a[i] = list(map(int.__add__,a[i],block[i]))
    if not smoke:
        require(next(source,None) is None)
    return {key:{mode:render(x) for mode,x in data.items()} for key,data in totals.items()}


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    pins,records,info = collect(smoke)
    if smoke:
        seal = None
    elif sys.argv[1]=='--collect':
        seal = commit(pins,info,'seal442c.json')
    else:
        seal = load('seal442c.json')
        require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins)
                and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**score(records,pins,smoke))
    if sys.argv[1]=='--verify':
        require(load('results442c.json')==doc)
    elif not smoke:
        with (HERE/'results442c.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print(info,doc['total']['combined']['first_q1'])


if __name__=='__main__':
    main()
