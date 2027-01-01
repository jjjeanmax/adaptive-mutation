"""Cross-check 441B with integer multiplicities, without reading R06 labels.

--training-only verifies all training cells before a test. With no arguments
it also checks the published totals, the controls and the 80/5 gates.
"""
from collections import Counter, defaultdict
from math import fsum
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture441b import fit, read_set, require, predict, SHIFTS


def masses():
    # Build all 33 histories explicitly without views(), no fractional additions.
    raw = defaultdict(lambda: defaultdict(Counter))
    for name,j,*_,lines in read_set('train'):
        unit = (name,j)
        for line in lines:
            for shift in (None,*range(32)):
                past = ()
                for i,(op,code,label) in enumerate(line):
                    raw[None][unit][label] += 1
                    raw[(past,op)][unit][label] += 1
                    status = code if shift is None or (i+shift)%32>=4 else None
                    past = (*past,(op,status))[-3:]
    return raw


def distribution(rows,k,prior):
    if k=='fixed':
        scale = lambda n: 1
    elif k=='inf':
        scale = lambda n: 1/33
    else:
        scale = lambda n: (k+1)/(n+33*k)
    parts = [(row,scale(sum(row.values()))) for row in rows.values()]
    values = tuple(prior[q]+fsum(row[q]*weight for row,weight in parts)
                   for q in range(6))
    return tuple(v/fsum(values) for v in values)


def train_check():
    params = fit()
    _,table,roots,units = params
    raw = masses()
    base = raw.pop(None)
    require(units=={'r04':36,'r05':36} and len(base)==72)
    require(sum(sum(row.values()) for row in base.values())==37936*33)
    require(set(raw)==set(table))
    largest = 0.
    for i,k in enumerate(('fixed',0,4,'inf')):
        r = distribution(base,k,(int(k!='fixed'),)*6)
        for key in [None,*table]:
            ref = r if key is None else distribution(raw[key],k,r)
            new = (roots if key is None else table[key])[i]
            largest = max(largest,max(abs(x-y) for x,y in zip(ref,new,strict=True)))
    require(largest<1e-10)
    # Current completion, route, later operations and future statuses cannot
    # affect the prediction already issued for a given history.
    line = [('a','G',200),('b','O',200),('c','C',401),('d','H',200)]
    for s in SHIFTS:
        guessed = predict(params,line,s)
        for j,(_,op,code) in enumerate(line):
            changed = line[:j]+[('other',op,404)]
            require(predict(params,changed,s)==guessed[:j+1])
    print('training keys, maximum probability discrepancy',len(table),largest)
    return roots


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(roots):
    doc,seal = read('results441b.json'), read('seal441b.json')
    ref = read('results433c.json')['groups']
    require(seal==doc['seal'] and seal['blocks']==216 and seal['priors']==[list(p) for p in roots])
    require(set(ref)==set(doc['groups']))
    for name,data in doc['groups'].items():
        old = ref[name]
        require(data['n']==old['n'] and data['brier']['fixed']==old['brier']['fixed'])
        for key in ('424','fixed_max','fixed_95'):
            require(data['answers'][key]==old['answers'][key])
    for tag in ('full','loss'):
        def row(group):
            return doc['groups'][tag+'/'+group]
        for group,parts in [('q0',('routine','preparation')),('pairs',('same','diff')),
                            ('all',[f'q{q}' for q in range(6)]),
                            ('switch',[f'to_q{q}' for q in range(6)]),
                            ('diff',[f'pair_q{q}' for q in range(1,6)])]:
            total = row(group)
            require(sum(row(p)['n'] for p in parts)==total['n'])
            for model,fields in total['answers'].items():
                require(all(sum(row(p)['answers'][model][k] for p in parts)==v
                            for k,v in fields.items()))
            for model,brier in total['brier'].items():
                avg = fsum(row(p)['n']*row(p)['brier'][model] for p in parts)/total['n']
                require(abs(brier-avg)<2e-11)
        for branch in ('max','95'):
            model = 'k4_'+branch
            failed = []
            for prefix in ('q','to_q'):
                for j in range(6):
                    group = prefix+str(j)
                    r = row(group)
                    ans = r['answers'][model]
                    if 5*ans['correct']<4*r['n'] or 20*ans['excluded']>r['n']:
                        failed.append(group)
            print(tag,model,'failed gates',failed)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--training-only']))
    p = train_check()
    if not sys.argv[1:]:
        check(p)
