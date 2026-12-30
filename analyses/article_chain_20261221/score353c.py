"""Post-seal SQL and file verification. Outcome remains local. Export only counts."""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture353c as c
from capture353c import w,check,digest
import verify41 as v
from metrics41 import _transitions,PHASES,MODES


def detail(rows,estimates,rule,delay,reference):
    counts={}
    outcomes=[]
    change=Counter()
    for r,choice in zip(rows,estimates,strict=True):
        truth=r[reference]
        roles=choice[rule] if r['age']+delay<c.AGE else list(PHASES)
        baseline=choice['D'] if r['age']+delay<c.AGE else list(PHASES)
        if roles!=baseline:
            change['changes']+=1
            change['rescued']+=truth not in baseline and truth in roles
            change['new_exclusions']+=truth not in roles and truth in baseline
            change['sacrificed']+=baseline==[truth]
        y=0 if roles==[truth] else 1 if truth not in roles else 2
        outcomes.append(y)
        for label in ('all',truth,r['mode'],r['mode']+'/'+truth,'same' if r['same'] else 'different',
                      'equal' if r['equal'] else 'unequal'):
            counts.setdefault(label,[0,0,0])[y]+=1

    def passes(label):
        a,b,d=counts[label]
        n=a+b+d
        return n>0 and a*5>=n*4 and b*20<=n
    modes=[m for m in MODES if all(passes(m+'/'+q) for q in PHASES)]
    phases=[q for q in PHASES if passes(q)]
    transitions=_transitions(rows,reference,outcomes)
    passed=(len(phases)==6 and len(modes)==len(MODES) and transitions['passed'])
    result=dict(counts=counts,change=change,phases=phases,modes=modes,passed=passed,
                transitions=transitions)
    if delay or reference=='q':
        return dict(total=counts['all'],phases=phases,n_modes=len(modes),passed=passed,
                    changes=transitions['changes'],change=change)
    return result


def score(node,estimates):
    # Reconstitute the actual slot, ticket, independent transaction sum and timing.
    rows=v.load(node)
    original=v.summary(rows)['full']
    guesses=[]
    for r,(k,a) in zip(rows,estimates,strict=True):
        check(k==digest(json.dumps(r['key']).encode()),'join')
        check(set(a)==set(w.RULES) and all(roles and set(roles)<=set(PHASES)
                                         for roles in a.values()),'output')
        check((a['D'] if r['age']<c.AGE else list(PHASES))==r['answers']['demand'],'baseline')
        check(set(a['C'])>=set(a['D']),'C must never create exclusions')
        guesses.append(a)
    out={}
    for rule in w.RULES:
        for ref,ms in (('use',0),('use',1),('use',10),('q',0)):
            out[rule+'/'+ref+'/'+str(ms)]=detail(rows,guesses,rule,ms*10**6,ref)
    prior=original['use']['demand']
    rec=out['D/use/0']
    check(all(prior['counts']['total' if k=='all' else k.replace('/','_')]==value
              for k,value in rec['counts'].items()),'baseline count')
    check(prior['transitions']==rec['transitions'],'baseline transitions')
    check(original['q']['demand']['counts']['total']==out['D/q/0']['total'],'owner')
    return out


if __name__=='__main__':
    seal=json.loads(c.SEAL.read_bytes())
    check(c.pins()==seal['pins'] and seal['files'].keys()==c.SEALS.keys(),'input')
    results={}
    for name,pin in seal['files'].items():
        raw=c.dest(name).read_bytes()
        check(digest(raw)==pin,'predictions')
        result=results[name]=score(name,json.loads(zlib.decompress(raw)))
        print(name,[result[r+'/use/0']['counts']['all'] for r in w.RULES],flush=True)
    check(c.pins()==seal['pins'],'source changed')
    c.save(HERE/'results353c.json',(json.dumps(results,sort_keys=True,indent=2)+'\n').encode())
