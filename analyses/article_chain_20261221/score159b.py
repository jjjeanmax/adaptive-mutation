"""Join the screened forecasts only after validating their binding and fingerprints."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture159b as d
from capture159b import check,digest,read,HERE,save,c,b,p,ALL,Estimates
from score159 import reference,matching,quality,chronology

PIN='322ae3496ed69a464b64721bcd52d1c8d71048c9046915c55c38727f79777911'


def join(cells,match,answers,truth,mode,source):
    check(len(answers)==len(truth))
    pairs=defaultdict(Counter)
    for i,name in enumerate(Estimates._fields):
        key=f'{source}/{mode}/{name}'
        for a,q in zip(answers,truth,strict=True):
            old,value,s=a[0],a[i],a[1]
            y=1<<q
            for field in ('all',f'q{q}'):
                row=cells[key][field]
                row['total']+=1
                row['right']+=int(value==y)
                row['excluded']+=int(not value&y)
                row['unknown']+=int(value!=y and bool(value&y))
                row['new_error']+=int(not value&y and bool(old&y))
                row['restored']+=int(bool(value&y) and not old&y)
                row['lost_vs_set']+=int(s==y and value!=y)
                row['missed_active']+=int(q>0 and value==1)
                row['disagree']+=int(s!=a[5])
                row['conflict']+=int(not s&a[5])
                row['prevented']+=int(not s&y and bool(value&y))
        for q,left,right in match:
            check(truth[left]==0 and truth[right]==q)
            for tag in ('all',f'q{q}'):
                row=pairs[key,tag]
                row['n']+=1
                row['right']+=int(answers[left][i]==1 and answers[right][i]==1<<q)
                row['excluded']+=int(not answers[left][i]&1 or not answers[right][i]&(1<<q))
    return pairs


def compare(results,pairs,name):
    out={}
    for mode in ('single','bursts'):
        base,run=[f'r08b/{mode}/{tag}' for tag in ('reset',name)]
        errors=[results[run]['q'+str(q)]['excluded']-results[base]['q'+str(q)]['excluded']
                for q in range(6)]
        gain=results[run]['all']['right']-results[base]['all']['right']
        matched=pairs[run]['all']['right']-pairs[base]['all']['right']
        out[mode]=dict(errors=errors,correct_gain=gain,pair_gain=matched,
                       passed=max(errors)<=0 and gain>0 and matched>0)
    return out


def evaluate(folder,root):
    check(digest(HERE/'sealed159b.json')==PIN)
    tape=read('sealed159b')
    check(tape['program']==d.pins() and tuple(tape['views'])==Estimates._fields and tape['input']==d.PIN)
    chronology.provenance(root)
    scores,pairs=[defaultdict(lambda:defaultdict(Counter)) for _ in range(2)]
    prior=read('score159')
    cases=tape['entries']
    missing=Counter()
    for part,i,record,rows,n in c.batches(folder,root):
        missing[part]+=n
        views={}
        for mode in c.MODES:
            lost,seal,blob=cases.pop(f'{part}/{i}/{mode}')
            views[mode]=p.unpack(blob)
            check(n==lost and seal==c.fingerprint(views[mode]) and len(rows)==len(views[mode]))
            for a,x in zip(views[mode],views['clean'],strict=True):
                check(len(a)==6 and all(type(z) is int and 1<=z<=ALL for z in a))
                check(x[0]==x[1] and x[5]==a[5])
                check(all(z&x[0]==x[0] for z in a[1:5]))
                check(a[4]==a[0]|a[1] and a[2] in (a[1],a[4]) and a[3] in (a[1],a[4]))
        if part=='r08b':
            refs=reference(record)
            matches=list(matching(refs,False))
            tags=chronology.ordering(record)
            labels={part:[x[3] for x in refs],
                    'order':[r[4] if tag=='before' else r[3] for tag,r in zip(tags,refs,strict=True)]}
        else:
            labels={part:b.conditional(record)[1]}
            matches=[]
        for mode,answers in views.items():
            for source,truth in labels.items():
                pairs_for_run=join(scores,matches if source=='r08b' else [],answers,truth,mode,source)
                for (key,tag),row in pairs_for_run.items():
                    pairs[key][tag].update(row)
    check(not cases and missing==prior['unbound'])
    for k,g in scores.items():
        source,mode,name=k.split('/')
        if name in ('compatible','reset'):
            related=source+'/'+mode+'/'+('set' if name=='compatible' else 'break')
            for tag,row in g.items():
                check(all(row[field]==prior['results'][related][tag][field]
                          for field in ('total','right','excluded','unknown','missed_active','new_error')))
    return dict(source=PIN,results=scores,pairs=pairs,unbound=missing,
                criteria={k:quality(v) for k,v in scores.items()},
                comparison={k:compare(scores,pairs,k) for k in ('screened','relaxed','no_objects')})


if __name__=='__main__':
    save('score159b',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
