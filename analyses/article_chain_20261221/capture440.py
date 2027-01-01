"""Evaluate every admissible assignment. No stored order or status is inferred by fitting."""
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438b import c,commit,load,seal_digest,require
from capture434b import fit
from phase_prepared440 import Alternatives, Branches

MODES = ('full','loss')
ARMS = ('bound','union')


def sequence(row):
    seq = [(e['received_s'],i,e) for i,e in c.ref.direct(row).items()]
    seq += [(e['time_s'],None,e) for e in row['clients']]
    seq.sort(key=lambda t:t[0])
    require(all(x[0]<y[0] for x,y in zip(seq,seq[1:])))
    return seq


def trace(row,branches):
    data = []
    peak = 0
    for loss in (False,True):
        model = Alternatives(branches)
        transitions = []
        number = 0
        for t,i,e in sequence(row):
            if i is None:
                forecasts = ()
                edges = model.returned(c.ref.ACTORS.index(e['actor']),e['status'])
            else:
                forecasts = model.issue(c.operation(e))
                edges = model.registered(e['status'],loss and number%32<4)
                number += 1
            peak = max(peak,len(model.states))
            transitions.append((forecasts,edges))
        require(all(a is b is None for _,_,a,b in model.states))
        data.append(transitions)
    return data,peak


def collect(smoke):
    b = Branches(fit())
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


def main():
    require(sys.argv[1:] in (['--collect'],['--verify'],['--smoke']))
    smoke = sys.argv[1]=='--smoke'
    pins,records,info = collect(smoke)
    if smoke:
        seal = None
    elif sys.argv[1]=='--collect':
        seal = commit(pins,info,'seal440.json')
    else:
        seal = load('seal440.json')
        require(seal['observations']==seal_digest(pins) and seal['blocks']==len(pins)
                and all(seal[k]==v for k,v in info.items()))
    from score440 import score
    doc = dict(seal=seal,**score(records,pins,smoke))
    if sys.argv[1]=='--verify':
        require(load('results440.json')==doc)
    elif not smoke:
        with (HERE/'results440.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write('\n')
    print(info,doc['total']['loss']['first_q4'])


if __name__=='__main__':
    main()
