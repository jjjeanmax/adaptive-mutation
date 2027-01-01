"""Verify the sealed 428 series from aggregates, without access to any raw trace."""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import random

HERE=Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(value):
    if not value:
        raise ValueError('inconsistent aggregate')


def load():
    seal=read('seal428')
    doc=read('results428')
    check(doc['seal']==seal and seal['blocks']==len(doc['blocks'])==16)
    check(seal['calibration']==read('seal369')['tables'])
    cells=list(product((0,1),(3,5),(0,1)))
    random.Random(428).shuffle(cells)
    data=defaultdict(Counter)
    for i,block in enumerate(doc['blocks']):
        d,l,c=cells[i//2]
        check((d,l,c)==tuple(block[k] for k in ('dwell','level','change')))
        r=block['reset']
        check(r==(i//4+i)%2 and block['order']==('TA','AT')[(i//2+r)%2])
        rows=block['counts']
        jobs,calls=rows['jobs'],rows['calls']
        check(1<=jobs['same']<=jobs['shared']==min(jobs['T'],jobs['A']))
        check(not r or jobs['shared']==jobs['same'])
        check(calls['matched_state']<=calls['job']<=calls['n']<=jobs['callsT'])
        check(sum(rows['reasons'].values())==calls['n'])
        groups=('all',str(r),f'{r}/{c}',block['order'])
        for key in ('jobs','calls','reasons','zero','routine/cautious','routine/cautious_loss'):
            for group in groups:
                data[group,key].update(rows.get(key,{}))
        for q in range(6):
            match=rows.get(f'match/q{q}',{})
            if q==0:
                check(sum(match.values())==sum(rows.get('zero',{}).values()))
            for method in ('effect','effect_loss'):
                a=Counter(rows[f'{method}/q{q}'])
                check(sum(match.values())==a['n'] and match.get('silent',0)==a['no_call'])
                check(all(type(x) is int and 0<=x<=a['n'] for x in a.values()))
                check(a['strict']<=a['own']<=a['exact']<=a['n']-a['excluded']-a['missing'])
                check(a['strict']<=a['instant']<=a['bound']<=a['common'])
                check(a['strict']<=a['possible_strict']<=a['bound'])
                check(a['own']==a['strict']+a['clock']+a['absent'])
                check(a['common']<=a['n']-a['no_call'])
                check(a['same_strict']<=a['job_strict']<=a['job_pair'])
                check(a['added_same']<=a['added'] and a['job_strict']+a['lost']==a['strict']+a['added'])
                check(not r or a['same_strict']==a['job_strict'] and a['same_pair']==a['job_pair'])
                for group in groups:
                    data[group,method].update(a)
                    data[group,method,q].update(a)
            for k in ('n','common','no_call','same_pair','job_pair'):
                check(rows[f'effect/q{q}'].get(k)==rows[f'effect_loss/q{q}'].get(k))
    return data


def show(data):
    keys='n exact excluded own strict absent clock common job_pair same_pair job_strict same_strict added_same lost instant bound'.split()
    print('group mode',*keys)
    for group in ('0','1','0/0','0/1','1/0','1/1','AT','TA','all'):
        print(group,dict(data[group,'jobs']))
        for mode in ('effect','effect_loss'):
            print(group,mode,*(data[group,mode][k] for k in keys))
    for q in range(6):
        for mode in ('effect','effect_loss'):
            print(q,mode,*(data['all',mode,q][k] for k in keys))
    print(dict(data['all','zero']))


if __name__=='__main__':
    show(load())
