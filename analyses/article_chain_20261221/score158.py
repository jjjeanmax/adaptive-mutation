"""Verify forecasts before joining the scenario and actor records. No decisions sent."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import capture158 as c
from capture158 import HERE, check, digest, read, save
from score138 import reference, matching

SEAL = 'b1d7a79cbab8c147b651a630825486cda1a73f806f927ab39b6074679011a67d'


def update(counts,mask,phase):
    counts['total']+=1
    counts['right']+=int(mask==1<<phase)
    counts['unknown']+=int(mask.bit_count()>1)
    counts['excluded']+=int(not mask & 1<<phase)


def quality(rows):
    by_phase = [rows['q'+str(i)] for i in range(6)]
    return dict(correct=all(row['total'] and 5*row['right']>=4*row['total'] for row in by_phase),
                error=all(row['total'] and 20*row['excluded']<=row['total'] for row in by_phase))


def compare(groups,pairs):
    x,y = (groups['clean/'+k+'/chosen'] for k in ('joint','verbs'))
    a,b = (pairs['clean/'+k+'/chosen']['all'] for k in ('joint','verbs'))
    changes = [x[f'q{i}']['right']-y[f'q{i}']['right'] for i in range(6)]
    return dict(changes=changes,pairs=a['right']-b['right'],
                improved=min(changes)>=0 and a['right']>b['right'] and quality(x)['error'])


def evaluate(root):
    check(digest(HERE/'sealed158.json')==SEAL)
    sealed = read('sealed158')
    check(digest(HERE/'model158.json')==sealed['model'] and sealed['archive']==c.m.PUBLIC_SHA)
    model = c.load()
    entry = dict(sealed['entries'])
    groups,pairs,runs = [defaultdict(lambda:defaultdict(Counter)) for _ in range(3)]
    for i,record in enumerate(c.m.source(root)):
        inputs = list(c.source(record))
        outputs = {mode:list(c.answers(inputs,mode,i,model)) for mode in c.MODES}
        for mode,answers in outputs.items():
            check(c.seal(answers)==entry.pop(f'{mode}/{i}'))
        refs = reference(record)
        matches = list(matching(refs,False))
        for mode,answers in outputs.items():
            for j,name in enumerate(c.VIEWS):
                for v,level in enumerate(('chosen','half')):
                    k = f'{mode}/{name}/{level}'
                    masks = [res[j][v] for vec,res in answers]
                    for mask,ref in zip(masks,refs,strict=True):
                        q=ref[3]
                        update(groups[k]['all'],mask,q)
                        update(groups[k][f'q{q}'],mask,q)
                        update(runs[k][str(i)],mask,q)
                    for q,left,right in matches:
                        check(refs[left][3]==0 and refs[right][3]==q)
                        equal=answers[left][0][j]==answers[right][0][j]
                        check(not equal or masks[left]==masks[right])
                        for tag in ('all',f'q{q}'):
                            row=pairs[k][tag]
                            row['n']+=1
                            row['right']+=int(masks[left]==1 and masks[right]==1<<q)
                            row['same_features']+=int(equal)
                            row['same_mask']+=int(masks[left]==masks[right])
    check(not entry)
    for k in groups:
        check(groups[k]['all']['total']==6088 and pairs[k]['all']['n']==328)
        for row in groups[k].values():
            check(row['total']==row['right']+row['excluded']+row['unknown'])
    return dict(source=SEAL,groups=groups,pairs=pairs,runs=runs,
                comparisons=compare(groups,pairs),criteria={k:quality(v) for k,v in groups.items()})


if __name__=='__main__':
    save('score158',evaluate(Path(sys.argv[1])),sys.argv[2:])
