"""Audit 200. No phase references are used by predict200."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict200 as p
from score199 import HERE, check, c, digest, save, reference, groups, both, gates, archives
from handover144 import segments, WINDOW

SEAL = '447f0a9c950db618a764958b613e574e2c748e0350cd8737ab21ea52964d6024'
MODEL = '4d307f4dd87311c70f4807fea60dcb71f57e05950cc3167bc4d71ff5a5c55403'
PREV = '36893eb92710a69d3305e60dcf485d736b5b7c1c87e113988c239755ff823039'
MODES = ('single','bursts')
NAMES = ('base',*p.NAMES)


def add(v,q,a,b):
    truth = 1<<q
    v['n']+=1
    v['correct']+=int(a==truth)
    v['wrong']+=int(a.bit_count()==1 and a!=truth)
    v['excluded']+=int(not a&truth)
    v['max_excluded']+=int(not a&b&truth)
    v['worst']+=int(a==b==truth)


def firsts(rec,refs):
    cases = {}
    for case in segments(rec,refs,Counter()):
        j = next((j for j in case.calls if refs[j][0]>case.start),None)
        if j is not None:
            check(j not in cases and refs[j][3]==case.phase)
            cases[j] = case.start
    return cases


def revised(old,rows,mode,idx):
    values = list(old)
    last = -1
    for j,s,b,*out in rows:
        check(last<j<len(values) and (s,b)[mode]==int(old[j]==(63,63)))
        check(len(out)==4 and all(type(v) is int and 1<=v<=63 for v in out))
        last = j
        if idx and (s,b)[mode]:
            values[j] = (out[idx-1],)*2
    return tuple(values)


def verify(counts,pairs,name):
    passed = True
    for mode in MODES:
        tag = f'r08b/{mode}/'
        prior,v = counts[tag+'base'],counts[tag+name]
        passed &= v['first_q1']['correct']>prior['first_q1']['correct']
        for k,before in pairs[tag+'base'].items():
            passed &= all(pairs[tag+name][k][t]>=before[t] for t in ('correct','worst'))
        for part in p.PARTS:
            tag = f'{part}/{mode}/'
            before,after = counts[tag+'base'],counts[tag+name]
            passed &= not after.get('new',{}).get('excluded',0)
            for q in range(6):
                k = 'q'+str(q)
                passed &= all(after[k][t]>=before[k][t] for t in ('correct','worst'))
    return passed


def evaluate(folder,root):
    for stem,d in (('sealed200',SEAL),('model200',MODEL),('score199b',PREV)):
        check(digest(HERE/(stem+'.json'))==d)
    prior = c.read('score199b')
    doc = c.read('sealed200')
    check(doc['model']==MODEL and doc['pins']==p.pins() and tuple(doc['names'])==p.NAMES)
    baseline = p.baseline()
    def grid():
        return defaultdict(lambda:defaultdict(Counter))
    counts,pairs,alone = grid(),grid(),grid()
    changes = defaultdict(list)
    activity = defaultdict(Counter)
    unbound = Counter()
    for part in p.PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            refs,matched,first = (),(),{}
            if part=='r08b':
                refs = reference(rec)
                labels = [r[3] for r in refs]
                matched,all_first = groups(refs)
                first = firsts(rec,refs)
                check(set(first)=={j for j in all_first if labels[j]!=0})
                for case in segments(rec,refs,Counter()):
                    activity[f'q{case.phase}'].update(n=1,available=int(
                        any(refs[j][0]>case.start for j in case.calls)))
            else:
                raw,labels,no = archives.frozen.c.model.w.p.assigned(rec)
                check(raw==archives.historical_inputs(rec))
                unbound[part]+=no
            rows = doc['records'].pop(f'{part}/{i}')
            for j,_,_,*out in rows:
                for name,v in zip(p.NAMES,out,strict=True):
                    if v!=63:
                        for k in ('all',f'q{labels[j]}',f'mask_{v}/q{labels[j]}'):
                            add(alone[f'{part}/{name}'][k],labels[j],v,v)
            for m,mode in enumerate(MODES):
                old = baseline.pop(f'{part}/{mode}/{i}')
                check(len(labels)==len(old))
                for idx,name in enumerate(NAMES):
                    tag = f'{part}/{mode}/{name}'
                    cell = counts[tag]
                    pred = revised(old,rows,m,idx)
                    delta = Counter(n=0,correct=0,excluded=0)
                    for j,(q,(a,b)) in enumerate(zip(labels,pred,strict=True)):
                        add(cell['all'],q,a,b)
                        add(cell[f'q{q}'],q,a,b)
                        if j in first:
                            for key in ('first',f'first_q{q}'):
                                v = cell[key]
                                add(v,q,a,b)
                                v.update(in_window=int(refs[j][0]-first[j]<WINDOW),
                                         positive_slack=int(refs[j][0]<refs[j][1]),
                                         usable=int(a==1<<q and refs[j][0]<refs[j][1]),
                                         size=a.bit_count())
                        if (a,b)!=old[j]:
                            check(old[j]==(63,63) and a==b)
                            add(delta,q,a,b)
                            for k in ('new',f'new_q{q}',f'new_mask_{a}'):
                                add(cell[k],q,a,b)
                            if j in first:
                                add(cell[f'changed_first_q{q}'],q,a,b)
                    changes[tag].append([delta[k] for k in ('n','correct','excluded')])
                    for phase,l,r,method in matched:
                        for key in ('all',f'q{phase}/{method}'):
                            pairs[tag][key].update(n=1,correct=both(pred,l,r,phase,False),
                                  worst=both(pred,l,r,phase,True),
                                  excluded=int(not pred[l][0]&pred[l][1]&1
                                               or not pred[r][0]&pred[r][1]&(1<<phase)))
        print(part,i+1,flush=True)
    check(not doc['records'] and not baseline and unbound==prior['unbound'])
    check(sum(v['n'] for v in activity.values())==108)
    check(sum(v['available'] for v in activity.values())==90)
    for tag,cell in counts.items():
        if tag.endswith('/base'):
            original = tag[:-4]+'stable'
            for k in ('all',*(f'q{q}' for q in range(6))):
                check(cell[k]==prior['counts'][original][k])
            if tag.startswith('r08b/'):
                check(pairs[tag]==prior['pairs'][original])
                check(cell['first']['n']==90 and cell['first']['positive_slack']==10)
    return dict(seal=SEAL,model=MODEL,counts=counts,alone=alone,pairs=pairs,
                transitions=activity,unbound=unbound,changes=changes,
                phase_only={k:gates(v) for k,v in counts.items()},
                passes={name:verify(counts,pairs,name) for name in p.NAMES},
                external_incidents=None,received_before_use=None)


if __name__ == '__main__':
    save('score200',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
