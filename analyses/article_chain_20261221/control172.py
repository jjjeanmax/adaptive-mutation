"""Negative control for the cross-execution deadline on inert matched reads.

Compare two *ordinary* arms. Neither one observes STMT or samples a forecast.
The time immediately before sqlite3_step bounds a hypothetical sample from
below. No counterfactual timings are treated as measurements.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score172 as scorer
from capture172 import NAMES, OBSERVERS, a, c, check, digest, read, save, HERE
from score138 import reference, matching


def opportunity(x, y):
    """False if there cannot be an intermediate 100 ns stamp even at entry."""
    begin, returned, use = x[0],x[5],x[7]
    deadline = min(y[7],250_000_000)
    check(x[1:5]==[None]*4 and y[1:5]==[None]*4)
    check(0<=begin<=returned<=use and 0<=y[0]<=y[5]<=y[7])
    check(all(type(t) is int and t%100==0 for t in (begin,returned,use,deadline)))
    return (begin+100<min(returned,deadline), begin>=deadline)


def swap(first, second, q, arms, j, cells, bins, tag, earlier):
    left, past = opportunity(first,second)
    right, later = opportunity(second,first)
    for k in ('all',f'q{q}',f'pos{j}',earlier):
        cells[tag+'/'+k].update(n=1,first_possible=int(left),second_possible=int(right),
                                first_begin_late=int(past),second_begin_late=int(later),
                                both_possible=int(left and right),
                                tie_use=int(first[7]==second[7]))
    seen = []
    for idx in OBSERVERS:
        r = arms[idx][1][j]
        answers = []
        for raw in (first,second):
            answers.append(r[1]<r[2]<min(raw[7],r[4],r[7],250_000_000)
                           and bool(r[11]) and r[10]==1<<q)
        seen.append(tuple(answers))
        key = tag+'/'+NAMES[idx]
        bins[key].update(either=int(any(answers)),both=int(all(answers)),
                         first=int(answers[0]),second=int(answers[1]))
    return (left,right),seen


def score(root):
    check(digest(HERE/'times172.json')==scorer.TIME)
    d, t = read('times172'),read('score172')
    a.c.p.p.provenance(root)
    cells, bins, pairs = (defaultdict(Counter) for _ in range(3))
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(rec))
        refs = reference(rec)
        matches = list(matching(refs,False))
        for case in c.MODES:
            for n in a.SIZES:
                tag = f'{case}/{n}'
                archived = a.c.p.p.unpack(d['batches'].pop(f'{tag}/{i}'))
                outcomes = []
                for (_,g),(order,arms) in zip(groups,archived,strict=True):
                    earlier = 'raw_first' if order.index(0)<order.index(4) else 'repeat_first'
                    for j,(idx,_,_) in enumerate(g):
                        check(idx==len(outcomes))
                        outcomes.append(swap(arms[0][1][j],arms[4][1][j],refs[idx][3],arms,j,
                                             cells,bins,tag,earlier))
                for q,x,y in matches:
                    (l,r),v = outcomes[x]
                    (p,s),w = outcomes[y]
                    pairs[tag+'/ordinary'].update(n=1,first_possible=int(l and p),
                                                  second_possible=int(r and s),
                                                  both_possible=int(l and p and r and s))
                    for idx,(left,right) in zip(OBSERVERS,zip(v,w,strict=True),strict=True):
                        first, second = (z and u for z,u in zip(left,right,strict=True))
                        pairs[tag+'/'+NAMES[idx]].update(n=1,first=int(first),second=int(second),
                            either=int(first or second),both=int(first and second))
    check(not d['batches'])
    for k,cell in bins.items():
        for v in (cell,pairs[k]):
            ref = (t['scores'] if v is cell else t['pairs'])[k+'/all']
            check(v['first']==ref['primary'] and v['second']==ref['second'] and v['both']==ref['both'])
            check(v['either']+v['both']==v['first']+v['second'])
        check(pairs[k]['n']==328 and cells[k.rsplit('/',1)[0]+'/all']['n']==6088)
    return dict(bound=cells,controls=bins,pairs=pairs,clocks=scorer.TIME,
                time_quantum_ns=100,corporate_validation=None)


if __name__=='__main__':
    save('control172',score(Path(sys.argv[1])),sys.argv[2:])
