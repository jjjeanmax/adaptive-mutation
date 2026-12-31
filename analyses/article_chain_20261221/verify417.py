"""Reconstruct the synthetic outcomes and the feasible accounts without timing."""
import sys
import json
from collections import Counter, defaultdict
from pathlib import Path
from itertools import product

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture417 import ACTIVE, ARMS, digest, fixtures, require


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def alternatives(b, shift, hide):
    # Enumerate vectors once for both the original and the final balance.
    pieces = b.initial + b.added + (b.target,)
    choices = []
    hidden = False
    for j,p in enumerate(pieces):
        mask = p.accounts
        if hide and mask!=3 and (shift+j)%32<4:
            mask = 3
            hidden = True
        choices.append([i for i in [1,2] if mask&i])
    final, joint = defaultdict(set),defaultdict(set)
    for sides in product(*choices):
        a,both = 0,0
        for j,(s,p) in enumerate(zip(sides,pieces,strict=True)):
            if s==1:
                if j<6:
                    a += p.size
                if p.item!=b.returned:
                    both += p.size
        final[both].add(sides[-1])
        joint[a,both].add(sides[-1])
    return final,joint,hidden


def replay():
    results = []
    expected = defaultdict(lambda:defaultdict(Counter))
    for book,initial,worker,offset,data,q,size,cases in fixtures():
        s = book.scope
        before = sum(p.size for i,p in zip(initial[:6],book.initial,strict=True) if i==1)
        candidates = [alternatives(book,offset,hide) for hide in (False,True)]
        a,b,c,d,e,f,g,h = data[:8]
        values = [(84,a,b), (67,int(c<=d)), (84,b,e), (73,2*a+f), (66,e,f,g,h)]
        answer = values[q-1]
        possible = {j for j,t in enumerate(values,1) if t==answer}
        for account,changed,arms in cases:
            require(sorted(arms)==sorted(ARMS))
            ledger = [(p.item,p.size,i) for i,p in
                      zip(initial,book.initial+book.added,strict=True) if p.item!=book.returned]
            completed,deliver,repair = [],[],[]
            if worker:
                completed.append((s.old,worker,bytes([sum(data)]).hex()))
            if account:
                ledger.append((s.new,book.target.size,account))
                # The dispatcher records the continuation after all work has joined.
                completed.insert(0,(s.new,s.incumbent,bytes(answer).hex()))
                side = book.requested
                extra = bool(changed) != (account!=side)
                settled = bool(changed) or account==side
                if settled:
                    deliver.append((s.new,side,bytes(answer).hex()))
                if extra:
                    deliver.append((s.new,3-side,bytes(answer).hex()))
                if changed and account!=side:
                    repair.append((s.new,side))
                allowed = possible if extra else {0}
                phase = q if extra else 0
                end = sum(w for _,w,i in ledger if i==1)
                for arm in ACTIVE:
                    last,joint,hidden = candidates[int(arm.startswith('partial'))]
                    if arm in ('first','gap','stale'):
                        legal = {1,2}
                    elif arm in ('direct','both'):
                        legal = {account}
                    elif arm.endswith('last'):
                        legal = last[end]
                    else:
                        legal = joint[before,end]
                    require(account in legal)
                    forecast = {q if i!=side else 0 for i in legal}
                    if arm in ('gap','stale'):
                        forecast = set(range(6))
                    tags = ['all',size,'q'+str(phase),
                            'changed' if changed else 'unchanged',
                            'return_same' if side==account else 'return_other',
                            'stop' if not worker else 'same' if worker==s.incumbent else 'peer']
                    if hidden:
                        tags.append('actually_hidden')
                    for tag in tags:
                        expected[tag][arm].update(n=1,account=len(legal)==1,wrong=0,
                            conditional=forecast=={phase},conditional_excluded=phase not in forecast,
                            receiver_ambiguous=len(allowed)>1,
                            receiver_min=len(forecast)==1 and forecast==allowed,
                            receiver_max=len(forecast)==1 and not forecast.isdisjoint(allowed),
                            receiver_ex_min=forecast.isdisjoint(allowed),
                            receiver_ex_max=not allowed.issubset(forecast))
            result = (completed,deliver,sorted(ledger),[(s.old,s.incumbent,sum(data[:4]))],
                      [(s.new,book.requested,int(bool(account) and settled))],repair)
            results.append((initial,q,worker,account,changed,result))
    return digest(results),expected


def verify():
    doc = read('results417')
    pins = [read('seal417'+suffix) for suffix in ('','r','s')]
    require(len({t['observations'] for t in pins})==3)
    require(doc['observations']==pins[-1]['observations'])
    outcome_hash,expected = replay()
    require(doc['outcomes']==outcome_hash and doc['blocks']==1800)
    for pin in pins:
        require(pin['arms']==list(ARMS) and pin['blocks']==1800 and pin['outcomes']==outcome_hash)
    groups = doc['groups']
    require(set(groups)==set(expected))
    for k,arms in groups.items():
        require(set(arms)==set(expected[k]))
        for arm,r in arms.items():
            require(all(r[f]==n for f,n in expected[k][arm].items()))
            require(0<=r['three_clocks']<=r['strict']<=r['accepted']<=r['local']<=r['account'])
            require(0<=r['receiver_strict_min']<=r['conditional_strict']
                    <=r['receiver_strict_max']<=r['strict']<=r['possible_time']<=r['delivered']<=r['n'])
            require(r['exact']==r['excluded']==r['joint']==0)
    for arm,m in groups['all'].items():
        for partition in (('changed','unchanged'),('mixed','unit'),('peer','stop','same'),
                          ('return_same','return_other'),tuple('q'+str(i) for i in range(6))):
            require(all(sum(groups[k][arm][f] for k in partition)==n for f,n in m.items()))
        require(m['n']==1440 and m['receiver_ambiguous']==70)
        st = doc['starts']['all'][arm]
        require(st['n']==1800 and st['exact']+st['unknown']==1800)
        require(st['unknown']==(1800 if arm in ('gap','stale') else 0))
        pair = doc['pairs'][arm]
        require(pair['identical']==pair['paired']==pair['same_visible']==720)
        require(pair['correct_both']==0 and pair['debits']==2*pair['purposes'])
        require(m['account']==2*m['conditional']==2*m['conditional_excluded'])
    limits = [groups['q'+str(i)]['early']['n']//20 for i in range(6)]
    require(limits==[36,7,7,7,7,7] and sum(limits)==71)
    require(groups['peer']['early']['strict']==groups['all']['early']['strict']==21)
    for arm in ('partial','partial_last'):
        require(groups['actually_hidden'][arm]['strict']==1)
    ext = read('external417')
    for key in ('control','exploratory'):
        cohort = ext[key]
        steps = cohort['runs']*6
        require(steps==cohort['stats']['requested'])
        for counts in cohort['comparisons'].values():
            require(sum(counts.values())==steps and not counts['unresolved'])
    require(ext['control']['comparisons']['positive_duration']['fn']==24)
    require(ext['exploratory']['comparisons']['started']['fp']==18)
    print('417: 1800 outcomes match all seals, 1440 admissions, 720 opposite pairs, '
          'per-phase exclusion budget',sum(limits))


if __name__=='__main__':
    verify()
