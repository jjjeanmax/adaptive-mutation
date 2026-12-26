"""Paired receipt and overhead audit on frozen clocks only. No worker is started."""
from collections import Counter, defaultdict
from pathlib import Path
from random import Random
import sys

import score172 as old
from capture172 import NAMES, OBSERVERS, MODES, SEED, a, c, check, digest, read, save, HERE
from score138 import matching, reference

SCORE = '5978ec7d95e098af865b9b3fcda753279400f53e383d0ae32f8bbc5b02d05153'
TIME = '84d19570f68b7de4b7d473bd94e7513f14de9d7a72f0302f2e0f5bedf45324e8'
HISTORY = '25363af40e01a1f75fb0d18e837520a4f9c095975b02d3af49f8c3e832f9302c'
LIMIT = 250_000_000
CHECKS = ('live','primary','second','both','leave','leave_primary','leave_second','leave_both')
COMPARE = tuple((idx,ctl) for idx in OBSERVERS for ctl in (0,4)) + ((4,0),)


def verdict(row, q, first, second, u):
    """SAMPLE is inside the callback, LEAVE follows the final deadline check.

    Same-call time differences cancel the common origin; raw controls
    each start on their own clock reading. Only strict inequalities count.
    """
    check(type(u) is int and u>=0 and type(q) is int and q in range(6))
    entry,sample,leave,row_at,use = row[1],row[2],row[3],row[4],row[7]
    check(all(type(t) is int and t>=0 and t%100==0
              for t in (entry,sample,leave,row_at,use,first,second)))
    check(entry<=sample<=leave<=row_at<=use)
    check(row[11] in (0,1) and 1<=row[10]<=63 and (row[11] or row[10]==63))
    eligible = row[11]==1 and row[10]==1<<q and entry+2*u<sample
    def times(t):
        live = eligible and t+2*u<min(row_at,use,LIMIT)
        return (live, live and t+4*u<first, live and t+4*u<second,
                live and t+4*u<min(first,second))
    return times(sample)+times(leave)


def outcomes(row,q,first,second):
    bits = verdict(row,q,first,second,0) + verdict(row,q,first,second,100)
    check(all(not flag or bits[i] for i,flag in enumerate(bits[8:])))
    return bits


def add(cell, x, y=None):
    if y is not None:
        x = tuple(l and r for l,r in zip(x,y,strict=True))
    check(len(x)==2*len(CHECKS))
    cell['n'] += 1
    for i,name in enumerate(CHECKS):
        cell[name] += int(x[i])
        cell[name+'_u100'] += int(x[i+len(CHECKS)])
    cell['lost_at_leave'] += int(x[0] and not x[4])


def differences(x,y):
    # All fields are measured from the opening of their respective arms.
    return (x[7]-y[7],(x[7]-x[0])-(y[7]-y[0]),(x[9]-x[0])-(y[9]-y[0]))


def durations(seq):
    check(len(seq)>0)
    stats = old.summary(seq)
    stats.update(negative=sum(v<0 for v in seq), equal=seq.count(0),
                 positive=sum(v>0 for v in seq), lower=min(seq),
                 positive_u100=sum(v>400 for v in seq),
                 negative_u100=sum(v< -400 for v in seq))
    return stats


def compare_orders(data,tag,order,arms):
    for i,j in COMPARE:
        pair = tag+'/'+NAMES[i]+'-'+NAMES[j]
        position = 'earlier' if order.index(i)<order.index(j) else 'later'
        (meta,x),(ref,y) = arms[i],arms[j]
        for part in ('all',position):
            data[f'{pair}/{part}/cycle'].append(meta[6]-ref[6])
        for pos,(p,q) in enumerate(zip(x,y,strict=True)):
            delta = differences(p,q)
            for part in ('all',position,f'pos{pos}'):
                for name,v in zip(('to_use','read_to_use','read'),delta,strict=True):
                    data[f'{pair}/{part}/{name}'].append(v)


def measure(tag,groups,refs,matches,trace,seq,rng,cells,pairs,cost,per_run):
    key = tag+'/'+str(seq)
    tape = a.c.p.p.unpack(trace['batches'].pop(key))
    returns = a.c.p.p.unpack(trace['send_return'].pop(key))
    case = tag.split('/')[0]
    lost,*bits = refs['forecasts'][case]
    expected = old.driver.masks(bits)
    labels = refs['labels']
    check(lost==sum(c.c.r.losses(len(labels),case,seq)))
    check(all(len(x)==len(labels) for x in expected))
    old.check_parity(expected)
    old.verify_hash(trace['issued_hash'].pop(key),expected)
    results = {i:[] for i in OBSERVERS}
    for (_,g),(order,arms),back in zip(groups,tape,returns,strict=True):
        permutation = list(range(5))
        rng.shuffle(permutation)
        check(order==permutation and len(arms)==5 and len(back)==3)
        for i,arm in enumerate(arms):
            offered = tuple(expected[i][j] for j,_,_ in g)
            a.validate(arm,MODES[i],offered,back[i-1] if i in OBSERVERS else None)
        compare_orders(cost,tag,order,arms)
        for pos,(idx,_,_) in enumerate(g):
            q = labels[idx]
            first,second = (arms[k][1][pos][7] for k in (0,4))
            for i in OBSERVERS:
                check(idx==len(results[i]))
                row = arms[i][1][pos]
                flags = outcomes(row,q,first,second)
                results[i].append(flags)
                scope = tag+'/'+NAMES[i]
                for part in ('all',f'q{q}',f'pos{pos}'):
                    add(cells[scope+'/'+part],flags)
                add(per_run[scope+'/'+str(seq)],flags)
    for i,run in results.items():
        check(len(run)==len(labels))
        for q,l,r in matches:
            check(labels[l]==0 and labels[r]==q)
            for part in ('all',f'q{q}'):
                add(pairs[f'{tag}/{NAMES[i]}/{part}'],run[l],run[r])


def reconcile(cells,pairs,expected):
    for data,source in ((cells,'scores'),(pairs,'pairs')):
        check(set(data)==set(expected[source]))
        for tag,v in data.items():
            ref = expected[source][tag]
            check(all(v[k]==ref[k] for k in ('n','primary','second','both')))
            if source=='scores':
                check(v['live']==ref['primary']+ref.get('cause_ordinary',0))
                check(v['both_u100']==ref['both_uncertainty_100ns'])
            check(v['live']-v['leave']==v['lost_at_leave'])
            for u in ('','_u100'):
                for v0 in ('','leave_'):
                    top = 'leave' if v0 else 'live'
                    check(v[v0+'both'+u]<=min(v[v0+'primary'+u],v[v0+'second'+u]))
                    check(max(v[v0+'primary'+u],v[v0+'second'+u])<=v[top+u]<=v['n'])


def audit(root):
    check(digest(HERE/'times172.json')==old.TIME==TIME and digest(HERE/'score172.json')==SCORE)
    check(c.model.b.m.PUBLIC_SHA==HISTORY)
    a.c.p.p.provenance(root)
    frozen,trace,expected = old.driver.forecasts(),read('times172'),read('score172')
    check(trace['pins']==old.driver.pins() and trace['forecasts']==expected['forecasts']==old.PIN)
    check(trace['seed']==SEED and tuple(trace['names'])==NAMES and expected['time']==TIME)
    check(trace['sqlite']==a.SOURCES and trace['dll']==a.LIBRARY)
    cells,pairs,per_run = (defaultdict(Counter) for _ in range(3))
    cost = defaultdict(list)
    rng = Random(SEED)
    for seq,record in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(record))
        refs = reference(record)
        matches = list(matching(refs,False))
        missing,answers = frozen['entries'][f'r08b/{seq}']
        check(missing==0)
        data = dict(labels=[item[3] for item in refs],forecasts=answers)
        for case in c.MODES:
            for n in a.SIZES:
                tag = f'{case}/{n}'
                measure(tag,groups,data,matches,trace,seq,rng,cells,pairs,cost,per_run)
    check(not trace['batches'] and not trace['send_return'] and not trace['issued_hash'])
    reconcile(cells,pairs,expected)
    for tag,values in cost.items():
        if '/all/' in tag:
            check(len(values)==(5120 if tag.endswith('/cycle') else 6088))
    return dict(pins=dict(script=digest(Path(__file__)),history=HISTORY,time=TIME,
                          score=SCORE,forecasts=old.PIN),scores=cells,pairs=pairs,
                per_run=per_run, delta_ns={k:durations(v) for k,v in cost.items()},
                replay=True, new_timings=False, corporate_validation=None)


if __name__=='__main__':
    save('receipt173',audit(Path(sys.argv[1])),sys.argv[2:])
