"""Separate retrospective scoring. No new incident or delivery measurement."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

import capture261e as live
import score261c as before
from capture261e import MODES, HERE, a, ARMS, check, verify_or_write
from score259 import groups, reference, tally

LOCK = '5eaf9776819dd32651f2f6bb178735f0f6b52e87acc92da2d508cc55c4667950'
DEST = HERE/'score261e.json'


def routine(masks):
    counts = defaultdict(Counter)
    for k,(n,row) in masks.items():
        w,t,hidden,source = k.split('/')
        group = 'after_gap' if int(t)>250 else 'continuous'
        for arm,value in zip(ARMS,row,strict=True):
            for name in ('total',source):
                for band in ('any','wait' if int(w) else 'now'):
                    cell = counts['/'.join((group,band,name,arm))]
                    cell.update(n=n,correct=n*(value==1),ambiguous_kept=n*int(value!=1 and value&1),
                                excluded=n*int(not value&1),only_q3=n*(value==8))
    return counts


def score(root):
    check(a.c.digest(live.DEST)==LOCK)
    saved = json.loads(live.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(ARMS))
    old = before.read()
    changes = defaultdict(lambda:defaultdict(Counter))
    counts = defaultdict(lambda:defaultdict(Counter))
    passes = Counter()
    unique = Counter()
    prior = json.loads(live.control.DEST.read_bytes())['records']
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        clean = [r[0] for r in live.control.unpack(prior[f'{i}/clean'])]
        distinct = set()
        for mode in MODES:
            key = f'{i}/{mode}'
            rows = live.unpack(saved['records'].pop(key))
            control = live.control.unpack(prior.pop(key))
            check(len(refs)==len(rows)==len(control))
            baseline = [r[0] for r in rows]
            check(baseline==[r[2] for r in control])
            distinct.update(j for j,r in enumerate(control) if r[1]!=r[2])
            for arm,values in zip(ARMS,zip(*rows,strict=True),strict=True):
                name = mode+'/'+arm
                part = defaultdict(Counter)
                tally(part,refs,values,baseline,control,pairs,first)
                for k,v in part.items():
                    if k not in ('last','before_last'):
                        counts[name][k].update(v)
                for k,v in before.compare(refs,clean,values).items():
                    changes[name][k].update(v)
                phases = [part['q'+str(q)] for q in range(6)]
                if all(c['n'] for c in phases):
                    passes[name] += int(all(5*c['correct']>=4*c['n'] and
                                            c['n']>=20*c['excluded'] for c in phases))
        for j in distinct:
            unique.update(n=1,first=int(j in first))
            unique['q'+str(refs[j][3])] += 1
    check(not saved['records'] and not prior)
    tests = Counter()
    overview = {}
    for mode in MODES:
        claimed = old['calls'][mode+'/original_conditioned']
        for arm in ARMS:
            name = mode+'/'+arm
            c = counts[name]
            b = c['all']
            check(not b['gain'] and b['n']==6088)
            check(b['correct']+b['loss']==claimed['all']['correct'])
            check(c['first']['n']==93 and c['pairs']['n']==524)
            new = changes[name]['all']['new_exclusion']
            overview[name] = [b['correct'],b['excluded'],b['changed'],b['loss'],
                c['first']['correct'],c['pairs']['correct'],c['pair_q3']['correct'],new,passes[name]]
            if mode!='clean':
                tests[arm] += int(old['qualifies_before_time'][mode+'/original_conditioned']
                                  and not b['loss'] and not new and passes[name]==4)
    return dict(calls=counts,vs_clean=changes,routine=routine(saved['routine']),summary=overview,
                columns=['correct','excluded','added_q0','lost','first','pairs','q3_pairs','new','full_pass'],
                passes_out_of_16=tests,unique_transition_refinements=unique,seal=LOCK,
                script=a.c.digest(Path(__file__)),corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
