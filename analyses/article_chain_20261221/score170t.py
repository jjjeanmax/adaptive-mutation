"""Score both fixed estimators with identical ingress and two raw controls."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

import capture170t as driver
from capture170t import a, c, check, digest, read, save, HERE, PIN, NAMES, MODES
from score138 import reference, matching
from score167t import summary
from score168t import topic

TIME = 'dc83e4f1db7b971e5c8b64104795f59ada880642fe16d843e6482e59f37be9b5'


def compare_primary(base, chosen, pair_delta):
    delta = [y['primary']-x['primary'] for x,y in zip(base,chosen,strict=True)]
    check(len(delta)==6)
    return dict(by_phase=delta, pairs=pair_delta,
                improved=min(delta)>=0 and sum(delta)>0 and pair_delta>=0)


def verify_hash(pair, expected):
    check(pair==[sha256(bytes(expected[j])).hexdigest() for j in (1,2)])


def score(root):
    check(digest(HERE / 'times170.json') == TIME)
    x, predictions = read('times170'), driver.forecasts()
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
            check(all(len(refs)==len(e) for e in expected) and lost==sum(c.c.r.losses(len(refs),case,i)))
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
                    check(len(back)==2)
                    for mode,arm in enumerate(arms):
                        offered = tuple(expected[mode][j] for j,_,_ in g)
                        a.validate(arm,MODES[mode],offered,back[mode-1] if mode in (1,2) else None)
                    count += len(g)*4
                    for mode in (1,2):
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
                            gaps[key].update(n=1,overrun=int(closed>interval))
                        for j,((idx,_,_),obs) in enumerate(zip(g,rows,strict=True)):
                            check(idx==len(result[mode]))
                            q = refs[idx][3]
                            args = obs,q,arms[0][1][j],arms[3][1][j],expected[mode][idx],meta,2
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
                            cell = pairs[tag+'/'+NAMES[mode]+'/'+k]
                            cell['n']+=1
                            for j,kind in enumerate(('primary','second','both')):
                                cell[kind]+=int(decisions[left][j] and decisions[right][j])
                for one,two in zip(result[1],result[2],strict=True):
                    outcomes[tag].update(gain=int(two[0] and not one[0]),
                                         loss=int(one[0] and not two[0]))
    check(not x['batches'] and not x['send_return'] and not x['issued_hash'] and count==146112)
    check(all(len(values)==5120 for values in raw.values()))
    criteria,gains = {},{}
    quality = read('score170')
    check(quality['seal']==PIN)
    for case in c.MODES:
        for n in a.SIZES:
            tag = f'{case}/{n}'
            for mode in (1,2):
                key = tag+'/'+NAMES[mode]
                check(scores[key+'/all']['n']==6088 and pairs[key+'/all']['n']==328
                      and gaps[key]['n']==5108)
                for label in ('all',*(f'q{j}' for j in range(6))):
                    b = scores[key+'/'+label]
                    ref = quality['scores']['r08b/'+case+'/'+NAMES[mode]][label]
                    check(b['n']==ref['total'] and b['issue_excluded']==ref['excluded']
                          and b['issue_right']==ref['right']==b['correct']+b['missing_correct'])
                    check(b['both']<=min(b['primary'],b['second'])<=b['correct']<=b['present'])
                    check(b['excluded']<=b['issue_excluded'])
                criterion = [scores[key+f'/q{q}'] for q in range(6)]
                criteria[key] = all(t['n'] and 5*t['primary']>=4*t['n'] and
                                    20*t['issue_excluded']<=t['n'] for t in criterion)
            gains[tag] = compare_primary(
                [scores[tag+f'/base/q{q}'] for q in range(6)],
                [scores[tag+f'/chosen/q{q}'] for q in range(6)],
                pairs[tag+'/chosen/all']['primary']-pairs[tag+'/base/all']['primary'])
            check(sum(gains[tag]['by_phase'])==outcomes[tag]['gain']-outcomes[tag]['loss'])
    return dict(time=TIME,forecasts=PIN,n=count,scores=scores,pairs=pairs,
                ns={k:summary(v) for k,v in raw.items()},overrun=gaps,changes=outcomes,
                gains=gains,criteria=criteria,per_run=per_run,corporate_validation=None)


if __name__ == '__main__':
    save('score170t',score(Path(sys.argv[1])),sys.argv[2:])
