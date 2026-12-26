"""Score three fixed estimators with identical ingress and two raw controls."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

import capture172 as driver
from capture172 import a, c, check, digest, read, save, HERE, PIN, NAMES, MODES
from score138 import reference, matching
from score167t import summary
from score168t import topic

TIME = '84d19570f68b7de4b7d473bd94e7513f14de9d7a72f0302f2e0f5bedf45324e8'


def compare_primary(base, chosen, pair_delta):
    delta = [y['primary']-x['primary'] for x,y in zip(base,chosen,strict=True)]
    check(len(delta)==6)
    return dict(by_phase=delta, pairs=pair_delta,
                improved=min(delta)>=0 and sum(delta)>0 and pair_delta>=0)


def verify_hash(pair, expected):
    check(pair==[sha256(bytes(expected[j])).hexdigest() for j in driver.OBSERVERS])


def room(obs, control, phase, mask, cell):
    """Necessary condition under frozen entry, row, use and control stamps."""
    check(all(type(t) is int and t%100==0 for t in (obs[1],obs[2],obs[4],obs[7],control[7])))
    deadline = min(obs[4],obs[7],control[7],250_000_000)
    possible = obs[1]+100<deadline
    target = mask==1<<phase
    cell['entry_after_limit'] += int(obs[1]>=control[7])
    cell['one_tick_or_less'] += int(not possible)
    cell['room'] += int(possible)
    cell['room_correct'] += int(possible and target)
    cell['room_delivered_correct'] += int(possible and target and obs[11])
    return possible and target


def check_parity(d):
    check(len(d)==len(NAMES) and d[1]==d[2]==d[0]==d[4])
    check(all(m==new or m==63 for m,new in zip(d[2],d[3],strict=True)))


def engineering(ns,gaps,tag,left,right):
    k, j = (tag+'/'+NAMES[i] for i in (left,right))
    a,b = ns[k+'/issue'],ns[j+'/issue']
    check(a['n']==b['n'] and len(a['middle'])==len(b['middle']))
    return (sum(b['middle'])<sum(a['middle']) and b['p95']<a['p95'] and
            gaps[j]['overrun']<=gaps[k]['overrun'] and not gaps[j]['new_overrun'])


def score(root):
    check(digest(HERE / 'times172.json') == TIME)
    x, predictions = read('times172'), driver.forecasts()
    a.c.p.p.provenance(root)
    check(x['pins']==driver.pins() and x['forecasts']==PIN and x['seed']==driver.SEED)
    check(x['sqlite']==a.SOURCES and tuple(x['names'])==NAMES and x['dll']==a.LIBRARY)
    rng = Random(driver.SEED)
    scores,pairs,gaps,outcomes,per_run = (defaultdict(Counter) for _ in range(5))
    raw = defaultdict(list)
    count = 0
    for i, record in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(record))
        refs = reference(record)
        matches = list(matching(refs,False))
        for case in c.MODES:
            lost,*trace = predictions['entries'][f'r08b/{i}'][1][case]
            expected = driver.masks(trace)
            check_parity(expected)
            check(all(len(refs)==len(e) for e in expected) and lost==sum(c.c.r.losses(len(refs),case,i)))
            for n in a.SIZES:
                tag = f'{case}/{n}'
                k = f'{tag}/{i}'
                archived = a.c.p.p.unpack(x['batches'].pop(k))
                returns = a.c.p.p.unpack(x['send_return'].pop(k))
                verify_hash(x['issued_hash'].pop(k),expected)
                result = {idx:[] for idx in driver.OBSERVERS}
                for step, ((tick,g), (order,arms), back) in enumerate(
                        zip(groups,archived,returns,strict=True)):
                    sequence = list(range(5))
                    rng.shuffle(sequence)
                    check(sequence==order and len(arms)==5)
                    check(len(back)==3)
                    for mode,arm in enumerate(arms):
                        offered = tuple(expected[mode][j] for j,_,_ in g)
                        a.validate(arm,MODES[mode],offered,back[mode-1] if mode in driver.OBSERVERS else None)
                    count += len(g)*5
                    for mode in driver.OBSERVERS:
                        key = tag+'/'+NAMES[mode]
                        meta, rows = arms[mode]
                        issued, decoded, published, sent, arrived, before, closed, ready = meta
                        measurements = dict(issue=issued-back[mode-1],
                            cycle=closed, commit=closed-before, elapsed_issue=issued,
                            to_decode=decoded, handoff=arrived-sent)
                        measurements.update(publish=published-issued, available=ready)
                        for metric,delta in measurements.items():
                            check(delta>=0)
                            raw[key+'/'+metric].append(delta)
                        if step+1<len(groups):
                            interval = groups[step+1][0]-tick
                            gaps[key].update(n=1,overrun=int(closed>interval),
                                             new_overrun=int(closed>interval>=arms[mode-1][0][6]))
                        for j,((idx,_,_),obs) in enumerate(zip(g,rows,strict=True)):
                            check(idx==len(result[mode]))
                            q = refs[idx][3]
                            args = obs,q,arms[0][1][j],arms[4][1][j],expected[mode][idx],meta,2
                            hits = topic(scores[key+'/all'],*args)
                            can = room(args[0],args[2],q,args[4],scores[key+'/all'])
                            check(not hits[0] or can)
                            room(args[0],args[2],q,args[4],scores[key+f'/q{q}'])
                            topic(scores[key+f'/q{q}'],*args)
                            topic(scores[key+f'/pos{j}'],*args)
                            result[mode].append((*hits,can))
                            per_run[key+f'/{i}'].update(n=1,primary=int(hits[0]),both=int(hits[2]))
                for mode, decisions in result.items():
                    check(len(decisions)==len(refs))
                    for q,left,right in matches:
                        check(refs[left][3]==0 and refs[right][3]==q)
                        for k in ('all',f'q{q}'):
                            cell = pairs[tag+'/'+NAMES[mode]+'/'+k]
                            cell['n']+=1
                            for j,kind in enumerate(('primary','second','both','room_correct')):
                                cell[kind]+=int(decisions[left][j] and decisions[right][j])
                for one,two in ((1,2),(2,3)):
                    key = tag+'/'+NAMES[two]
                    for j,(l,r) in enumerate(zip(result[one],result[two],strict=True)):
                        changed = expected[one][j]!=expected[two][j]
                        diff = outcomes[key+('/new' if changed else '/same')]
                        diff.update(n=1,gain=int(r[0] and not l[0]),loss=int(l[0] and not r[0]))
                        outcomes[key].update(n=1,gain=int(r[0] and not l[0]),loss=int(l[0] and not r[0]))
    check(not x['batches'] and not x['send_return'] and not x['issued_hash'] and count==182640)
    check(all(len(values)==5120 for values in raw.values()))
    criteria,gains = {},{}
    ns = {k:summary(v) for k,v in raw.items()}
    quality = read('score171')
    check(quality['seal']==PIN)
    for case in c.MODES:
        for n in a.SIZES:
            tag = f'{case}/{n}'
            for mode in driver.OBSERVERS:
                key = tag+'/'+NAMES[mode]
                check(scores[key+'/all']['n']==6088 and pairs[key+'/all']['n']==328
                      and gaps[key]['n']==5108)
                for label in ('all',*(f'q{j}' for j in range(6))):
                    b = scores[key+'/'+label]
                    ref = quality['scores']['r08b/'+case+'/'+('chosen' if mode==3 else 'base')][label]
                    check(b['n']==ref['total'] and b['issue_excluded']==ref['excluded']
                          and b['issue_right']==ref['right']==b['correct']+b['missing_correct'])
                    check(b['both']<=min(b['primary'],b['second'])<=b['correct']<=b['present'])
                    check(b['excluded']<=b['issue_excluded'])
                    check(b['primary']<=b['room_delivered_correct']<=b['room_correct']<=b['room']<=b['n'])
                    check(b['n']==b['room']+b['one_tick_or_less'])
                criterion = [scores[key+f'/q{q}'] for q in range(6)]
                criteria[key] = all(t['n'] and 5*t['primary']>=4*t['n'] and
                                    20*t['issue_excluded']<=t['n'] for t in criterion)
            for one,two in ((1,2),(2,3)):
                old,key = (tag+'/'+NAMES[j] for j in (one,two))
                gains[key] = compare_primary(
                    [scores[old+f'/q{q}'] for q in range(6)],
                    [scores[key+f'/q{q}'] for q in range(6)],
                    pairs[key+'/all']['primary']-pairs[old+'/all']['primary'])
                check(sum(gains[key]['by_phase'])==outcomes[key]['gain']-outcomes[key]['loss'])
                check(outcomes[key]['n']==6088)
                gains[key]['faster'] = engineering(ns,gaps,tag,one,two)
                gains[key]['by_run'] = [per_run[key+'/'+str(j)]['primary']-per_run[old+'/'+str(j)]['primary']
                                        for j in range(12)]
                check(sum(gains[key]['by_run'])==sum(gains[key]['by_phase']))
    return dict(time=TIME,forecasts=PIN,n=count,scores=scores,pairs=pairs,
                ns=ns,overrun=gaps,changes=outcomes,
                gains=gains,criteria=criteria,per_run=per_run,corporate_validation=None)


if __name__ == '__main__':
    save('score172',score(Path(sys.argv[1])),sys.argv[2:])
