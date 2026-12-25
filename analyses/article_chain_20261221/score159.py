"""Join frozen observations to scenario labels. No held-out records exported."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture159 as c
from capture159 import b, check, digest, read, HERE, ALL, save
from score138 import reference,matching
from score158 import quality
import reference_order146 as chronology

PIN = 'e8a8e7331ba0ffc10b4658337bff693dc3ee5ce1643417b3523defbc5b2aaf54'


def tally(row,mask,q,old,full):
    check(type(mask) is int and 1<=mask<=ALL and type(q) is int and q in range(6))
    true = 1<<q
    correct = mask==true
    excluded = not (mask & true)
    row['total']+=1
    row['right']+=int(correct)
    row['excluded']+=int(excluded)
    row['unknown']+=int(not correct and not excluded)
    row['unrestricted']+=int(mask==ALL)
    row['missed_active']+=int(q>0 and mask==1)
    row['excluded_quiet']+=int(q==0 and excluded)
    row['added']+=int(correct and old!=true)
    row['lost']+=int(not correct and old==true)
    row['new_error']+=int(excluded and bool(old&true))
    row['recovered']+=int(not excluded and not old&true)
    row['dropped_full']+=int(mask&full!=full)
    row['extra_errors_vs_full']+=int(excluded and bool(full&true))


def compare(groups,pairs):
    results={}
    for mode in ('single','bursts'):
        key = 'r08b/'+mode+'/'
        a,z = (groups[key+tag] for tag in ('break','set'))
        pair_delta = pairs[key+'set']['all']['right']-pairs[key+'break']['all']['right']
        gain=z['all']['right']-a['all']['right']
        delta=[z['q'+str(q)]['excluded']-a['q'+str(q)]['excluded'] for q in range(6)]
        results[mode]=dict(pair_delta=pair_delta, gain=gain, more_exclusions=delta,
                           passed=pair_delta>0 and gain>0 and max(delta)<=0)
    return results


def score(folder,root):
    check(digest(HERE/'sealed159.json')==PIN)
    tape=read('sealed159')
    check(tape['source']==c.SEAL and tape['code']==c.pins())
    prior_scores=read('score158b')
    entries=tape['hashes']
    model,prior=c.inputs()
    chronology.provenance(root)
    groups=defaultdict(lambda:defaultdict(Counter))
    pairs=defaultdict(lambda:defaultdict(Counter))
    missing=Counter()
    for part,i,record,rows,n in c.batches(folder,root):
        missing[part]+=n
        outputs=dict(c.series(model,rows,i,part,n,prior))
        for mode,answers in outputs.items():
            check(entries.pop(f'{part}/{i}/{mode}')==[n,c.fingerprint(answers)])
        conditions={}
        matches=[]
        if part=='r08b':
            refs=reference(record)
            matches=list(matching(refs,False))
            tags=chronology.ordering(record)
            conditions[part]=[x[3] for x in refs]
            conditions['order']=[x[4] if tag=='before' else x[3] for x,tag in zip(refs,tags,strict=True)]
        else:
            conditions[part]=b.conditional(record)[1]
        for mode,answers in outputs.items():
            for j,tag in enumerate(c.TAGS):
                for source,labels in conditions.items():
                    key=f'{source}/{mode}/{tag}'
                    g=groups[key]
                    for r,q,clean in zip(answers,labels,outputs['clean'],strict=True):
                        for label in ('all','q'+str(q)):
                            tally(g[label],r[j],q,r[0],clean[0])
                    if source!='r08b':
                        continue
                    for q,left,right in matches:
                        check(labels[left]==0 and labels[right]==q)
                        for field in ('all','q'+str(q)):
                            ct=pairs[key][field]
                            ct['total']+=1
                            ct['right']+=int(answers[left][j]==1 and answers[right][j]==1<<q)
                            ct['excluded']+=int(not answers[left][j]&1 or not answers[right][j]&(1<<q))
    check(not entries and missing=={'r08b':0,'test':314,'r06':1950})
    for k,g in groups.items():
        name,mode,view=k.split('/')
        check(g['all']['total']==dict(r08b=6088,order=6088,test=24355,r06=168686)[name])
        if name=='r08b':
            check(pairs[k]['all']['total']==328)
        for label,row in g.items():
            check(row['total']==row['right']+row['unknown']+row['excluded'])
            if view in ('set','reported'):
                check(row['dropped_full']==0 and row['extra_errors_vs_full']==0)
            if view=='break' and (name=='r08b' or name in ('test','r06') and mode=='clean'):
                prior_key = (mode if name=='r08b' else name)+'/change/chosen'
                prior_row=prior_scores['groups'][prior_key][label]
                check(all(row[field]==prior_row[field] for field in ('total','right','excluded')))
    return dict(source=PIN,results=groups,pairs=pairs,unbound=missing,
                criteria={k:quality(v) for k,v in groups.items()},comparison=compare(groups,pairs))


if __name__=='__main__':
    save('score159',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
