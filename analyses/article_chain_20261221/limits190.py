"""Exact retrospective lower bounds for meeting both per-phase count targets.

One edit means fixing either the answer or the time for one request.
A time edit gives delivery under both controls. No clocks are edited in
the replay. This idealized bound is not a forecast of the effect of code.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score190 as trial
from score190 import HERE, check, digest, save
from score179t import bounds

SCORED = '83ba6aa55fdca32ecd76c001521ac3310aaa0c713aff603bb31bdedfddc7ee82'


def minimum(need, available):
    # need is the deficit under control 0 and under 2. A request with
    # index 3 helps both. Choosing these first can never cost more.
    a,b=need
    if a>available[1]+available[3] or b>available[2]+available[3]:
        return None
    return max(a,b,a+b-available[3])


def decompose(counts):
    # (right, punctuality), bits 1 and 2 denote the controls met.
    n=sum(counts.values())
    required=(4*n+4)//5
    issued=sum(counts[True,t] for t in range(4))
    correct=[sum(counts[True,t] for t in range(4) if t&bit) for bit in (1,2)]
    delivered=[sum(counts[r,t] for r in (False,True) for t in range(4) if t&bit)
               for bit in (1,2)]
    need=[max(0,required-x) for x in correct]
    clock=minimum(need,[counts[True,3^t] for t in range(4)])
    label=minimum(need,[counts[False,t] for t in range(4)])
    check((clock is not None)==(issued>=required))
    check((label is not None)==(min(delivered)>=required))
    return dict(n=n,required=required,issued=issued,correct=correct,delivered=delivered,
                correct_both=counts[True,3],time_edits_only=clock,label_edits_only=label,
                at_least_new_deliveries=max(0,required-min(delivered)),
                at_least_new_correct=max(0,required-issued),
                right=[counts[True,t] for t in range(4)],other=[counts[False,t] for t in range(4)])


def compute(root):
    check(digest(HERE/'score190.json')==SCORED)
    scores=trial.c.read('score190')['scores']
    tables=defaultdict(Counter)
    for _,tag,groups,tape,refs,_,_ in trial.verified(root):
        if not tag.endswith('/256'):
            continue
        for (_,items),(_,arms) in zip(groups,tape,strict=True):
            for j,(index,_,_) in enumerate(items):
                q=refs[index][3]
                row=arms[3][0][1][j]
                right=arms[3][2][j]==1<<q
                met=0
                for bit,k in ((1,0),(2,2)):
                    window=bounds(row,arms[k][0][1][j][7],arms[4][0][1][j][7])
                    if window['delivered']:
                        met|=bit
                tables[f'{tag}/direct/q{q}'][right,met]+=1
    check(len(tables)==18)
    result={k:decompose(v) for k,v in tables.items()}
    for key,cell in result.items():
        for i,suffix in enumerate(('','/plain')):
            old=scores[key+suffix]
            check(cell['issued']==old['issue_right'] and cell['n']==old['n']
                  and cell['correct'][i]==old['primary'] and cell['delivered'][i]==old['delivered'])
    return dict(source=SCORED,by_phase=result)


if __name__=='__main__':
    save('limits190',compute(Path(sys.argv[1])),sys.argv[2:])
