"""Audit both one-shot paths. Distinguish forecast error from missed delivery."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

import capture168t as driver
from capture168t import a, c, check, digest, read, save, HERE, PIN
from score138 import reference, matching
from score167t import add, summary
from audit167 import disposition

TIME = '6e4ebef4326150a632323e67811f1d40d432032b81debdc4469a37864b709f8a'


def verify_hash(pair, expected):
    check(len(expected)>0 and all(type(m) is int and 1<=m<=63 for m in expected))
    check(pair==[sha256(bytes(expected)).hexdigest()]*2)


def robust(obs, first, second, u):
    """Clock sensitivity. Each control elapsed time uses its own start reading."""
    check(type(u) is int and u>=0)
    return (obs[1]+2*u < obs[2] and
            obs[2]+2*u < min(obs[4],obs[7],250_000_000) and
            obs[2]+4*u < min(first[7],second[7]))


def topic(cell, obs, q, first, second, issued, meta, mode):
    hits = add(cell,obs,q,first,second)
    reason = disposition(obs,first,q)
    check((reason=='success') == hits[0])
    correct = issued==1<<q
    cell['issue_right'] += int(correct)
    cell['issue_excluded'] += int(not issued & (1<<q))
    cell['cause_'+reason] += 1
    cell['missing_correct'] += int(correct and not obs[11])
    cell['before_first_use'] += int(correct and obs[11] and obs[2]<first[7])
    cell['both_uncertainty_100ns'] += int(hits[2] and robust(obs, first, second, 100))
    cell['entry_tie'] += int(correct and obs[11] and obs[1]==obs[2])
    cell['row_tie_after_entry'] += int(correct and obs[11] and obs[1]<obs[2]==obs[4])
    cell['fixed_both_200ns'] += int(hits[2] and obs[1]+200 < obs[2] and
        obs[2]+200 < min(first[7],second[7],obs[4],obs[7],250000000))
    if mode==2:
        if correct and not obs[11]:
            if meta[0]>obs[1]:
                cell['miss_before_issue'] += 1
            elif meta[7]>obs[1]:
                cell['miss_before_ready'] += 1
            else:
                cell['miss_other'] += 1
        cell['publication_complete_early'] += int(meta[2]<obs[1])
        cell['not_ready_at_entry'] += int(meta[7]>obs[1])
        cell['before_published_return'] += int(obs[11] and obs[1]<=meta[2])
    return hits


def score(root):
    check(digest(HERE / 'times168.json') == TIME)
    x, predictions = read('times168'), driver.forecasts()
    a.c.p.p.provenance(root)
    check(x['pins']==driver.pins() and x['forecasts']==PIN and x['seed']==driver.SEED)
    check(x['sqlite']==a.SOURCES and tuple(x['names'])==a.NAMES and x['dll']==a.LIBRARY)
    rng = Random(driver.SEED)
    scores,pairs,gaps,outcomes,per_run = (defaultdict(Counter) for _ in range(5))
    raw = defaultdict(list)
    count = 0
    for i, record in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(record))
        refs = reference(record)
        matches = list(matching(refs,False))
        for case in c.MODES:
            lost,*trace = predictions['entries'][f'r08b/{i}'][1][case]
            expected = c.recover(trace,len(c.NAMES))[c.NAMES.index('chosen')]
            check(len(refs)==len(expected) and lost==sum(c.r.losses(len(refs),case,i)))
            for n in a.SIZES:
                tag = f'{case}/{n}'
                k = f'{tag}/{i}'
                archived = a.c.p.p.unpack(x['batches'].pop(k))
                returns = a.c.p.p.unpack(x['send_return'].pop(k))
                verify_hash(x['issued_hash'].pop(k),expected)
                result = {1:[],2:[]}
                for step, ((tick,g), (order,arms), back) in enumerate(
                        zip(groups,archived,returns,strict=True)):
                    sequence = list(range(4))
                    rng.shuffle(sequence)
                    check(sequence==order and len(arms)==4)
                    offered = tuple(expected[j] for j,_,_ in g)
                    for mode,arm in enumerate(arms):
                        a.validate(arm,mode,offered,back if mode==2 else None)
                    count += len(g)*4
                    for mode in (1,2):
                        key = tag+'/'+a.NAMES[mode]
                        meta, rows = arms[mode]
                        issued, decoded, published, sent, arrived, before, closed, ready = meta
                        measurements = dict(issue=issued-(decoded if mode==1 else back),
                            cycle=closed, commit=closed-before, elapsed_issue=issued,
                            to_decode=decoded, handoff=arrived-sent)
                        if mode==2:
                            measurements.update(publish=published-issued, available=ready)
                        for metric,delta in measurements.items():
                            check(delta>=0)
                            raw[key+'/'+metric].append(delta)
                        if step+1<len(groups):
                            interval = groups[step+1][0]-tick
                            gaps[key].update(n=1,overrun=int(closed>interval))
                        for j,((idx,_,_),obs) in enumerate(zip(g,rows,strict=True)):
                            check(idx==len(result[mode]))
                            q = refs[idx][3]
                            args = obs,q,arms[0][1][j],arms[3][1][j],expected[idx],meta,mode
                            hits = topic(scores[key+'/all'],*args)
                            topic(scores[key+f'/q{q}'],*args)
                            topic(scores[key+f'/pos{j}'],*args)
                            result[mode].append(hits)
                            per_run[key+f'/{i}'].update(n=1,primary=int(hits[0]),both=int(hits[2]))
                for mode, decisions in result.items():
                    check(len(decisions)==len(refs))
                    for q,left,right in matches:
                        check(refs[left][3]==0 and refs[right][3]==q)
                        for k in ('all',f'q{q}'):
                            cell = pairs[tag+'/'+a.NAMES[mode]+'/'+k]
                            cell['n']+=1
                            for j,kind in enumerate(('primary','second','both')):
                                cell[kind]+=int(decisions[left][j] and decisions[right][j])
                for one,two in zip(result[1],result[2],strict=True):
                    outcomes[tag].update(gain=int(two[0] and not one[0]),
                                         loss=int(one[0] and not two[0]))
    check(not x['batches'] and not x['send_return'] and not x['issued_hash'] and count==146112)
    check(all(len(values)==5120 for values in raw.values()))
    criteria,gains = {},{}
    quality = read('score168')
    check(quality['seal']==PIN)
    for case in c.MODES:
        for n in a.SIZES:
            tag = f'{case}/{n}'
            for mode in (1,2):
                key = tag+'/'+a.NAMES[mode]
                check(scores[key+'/all']['n']==6088 and pairs[key+'/all']['n']==328
                      and gaps[key]['n']==5108)
                for label in ('all',*(f'q{j}' for j in range(6))):
                    b = scores[key+'/'+label]
                    ref = quality['scores']['r08b/'+case+'/chosen'][label]
                    check(b['n']==ref['total'] and b['issue_excluded']==ref['excluded']
                          and b['issue_right']==ref['right']==b['correct']+b['missing_correct'])
                    check(b['both']<=min(b['primary'],b['second'])<=b['correct']<=b['present'])
                    check(b['excluded']<=b['issue_excluded'])
                criterion = [scores[key+f'/q{q}'] for q in range(6)]
                criteria[key] = all(t['n'] and 5*t['primary']>=4*t['n'] and
                                    20*t['issue_excluded']<=t['n'] for t in criterion)
            delta = [scores[tag+f'/ingress/q{q}']['primary']-
                     scores[tag+f'/service/q{q}']['primary'] for q in range(6)]
            check(sum(delta)==outcomes[tag]['gain']-outcomes[tag]['loss'])
            gains[tag] = dict(by_phase=delta,improved=min(delta)>=0 and sum(delta)>0)
    return dict(time=TIME,forecasts=PIN,n=count,scores=scores,pairs=pairs,
                ns={k:summary(v) for k,v in raw.items()},overrun=gaps,changes=outcomes,
                gains=gains,criteria=criteria,per_run=per_run,corporate_validation=None)


if __name__ == '__main__':
    save('score168t',score(Path(sys.argv[1])),sys.argv[2:])
