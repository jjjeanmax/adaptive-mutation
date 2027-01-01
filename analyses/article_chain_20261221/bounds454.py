"""Post-hoc sensitivity over all independent disputed pairs, ignoring local time."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture454 import c,prepare,BASE,ALL,require,sequence,load
from score440 import bounds,render,LEN
from score445 import permutations


def graph(row,seq,k,predict):
    assignments,checks = permutations(row,seq)
    # At the midpoint of a disputed pair, token 1 fixes the opposite
    # recipient of the second registration. Only completed suffixes matter.
    states = {(0,(),()):0}
    out,j,peak = [],0,1
    for t,i,e in seq:
        if i is None or t>=row['observation_end_s']:
            out.append(((),[(v,0,v) for v in states.values()]))
            continue
        op = c.operation(e)
        choices = assignments[i]
        pred,edges,new = [],[],{}
        for (src,h0,h1),index in states.items():
            require(index==len(pred))
            pred.append(tuple(predict(h,op) if (j+k)%32>=4 else ALL for h in (h0,h1)))
            for old,lane,token in choices:
                if old!=src:
                    continue
                h = [h0,h1]
                h[lane] = h[lane][-2:]+((op,e['status']),)
                key = (token,*h)
                target = new.setdefault(key,len(new))
                edges.append((index,lane,target))
        require(new and edges)
        out.append((pred,edges))
        states = new
        peak = max(peak,len(states))
        j += 1
    require(all(s==0 for s,_,_ in states))
    return out,peak,checks['pairs']


def compute():
    model = prepare()
    def predict(h,op):
        return model.issue(h,h,op)[BASE]
    totals = {}
    counts = Counter()
    for k,(src,_,row,_) in enumerate(c.inputs(False)):
        seq = sequence(row)
        events,peak,pairs = graph(row,seq,k,predict)
        counts['peak'] = max(counts['peak'],peak)
        counts['sessions'] += 1
        counts['pairs'] += pairs
        interval = bounds(row,events)
        for tag in (src,'total'):
            a = totals.setdefault(tag,[[0]*LEN,[0]*LEN])
            for side in range(2):
                a[side] = list(map(int.__add__,a[side],interval[side]))
    require(counts['pairs']==1160 and counts['sessions']==276)
    keep = ('n','available','bound','miss_bound','margin_bound','safety_bound')
    scores = {src:{tag:{k:v for k,v in vals.items() if k in keep}
                   for tag,vals in render(data).items()} for src,data in totals.items()}
    for test in ('primary','alternate'):
        fixture = load('results454.json')[test]
        for src,series in scores.items():
            for tag,v in series.items():
                if tag=='unresolved':
                    continue
                f = fixture[src]['recover'][tag]
                for key,x in zip(keep,(f['n'],f['available'],f['h'],f['e'],
                                       5*f['h']-4*f['n'],f['n']-20*f['e']),strict=True):
                    require(v[key][0]<=x<=v[key][1])
    return dict(counts=dict(counts),scores=scores)


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify']))
    result = compute()
    if sys.argv[1]=='--collect':
        with (HERE/'bounds454.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    require(load('bounds454.json')==result)
    print(result['counts'],result['scores']['total']['all'])
