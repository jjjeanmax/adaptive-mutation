"""Join the aligned responses to conditional reference labels only after sealing."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture158b as b
from score158 import check, digest, read, save, update, quality, reference, matching, HERE

SEAL = '56ed8ddb095e0d448be73256f6818f1e4f67e43a814f7d59bef6ff8f70fb58bc'


def compare(groups,pairs):
    x=groups['clean/rank/chosen']
    old=read('score158')
    names='change','joint'
    result={}
    for name in names:
        k='clean/'+name+'/chosen'
        ref=groups if name=='change' else old['groups']
        other=pairs if name=='change' else old['pairs']
        delta=[x[f'q{i}']['right']-ref[k][f'q{i}']['right'] for i in range(6)]
        gain=pairs['clean/rank/chosen']['all']['right']-other[k]['all']['right']
        result[name]=dict(delta=delta,pairs=gain,met=min(delta)>=0 and gain>0 and quality(x)['error'])
    return result


def evaluate(folder,root):
    check(digest(HERE/'sealed158b.json')==SEAL)
    sealed=read('sealed158b')
    check(sealed['model']==digest(HERE/'model158b.json') and sealed['archive']==b.m.PUBLIC_SHA)
    check(digest(HERE/'score158.json')=='c8fde3e2c67191a74c4d4f94cd02fbf951187ac0046a02fe952cb1cf93af80fc')
    model=b.load()
    entry=dict(sealed['entries'])
    groups,pairs,runs=[defaultdict(lambda:defaultdict(Counter)) for _ in range(3)]
    unassigned=Counter()

    def tally(mode,answers,labels,i,refs=None):
        matches=list(matching(refs,False)) if refs else []
        check(len(answers)==len(labels))
        for j,name in enumerate(b.VIEWS):
            for v,level in enumerate(('chosen','half')):
                k=f'{mode}/{name}/{level}'
                masks=[res[j][v] for vec,res in answers]
                for pos,(mask,q) in enumerate(zip(masks,labels,strict=True)):
                    update(groups[k]['all'],mask,q)
                    update(groups[k][f'q{q}'],mask,q)
                    if refs:
                        update(runs[k][str(i)],mask,q)
                        update(groups[k]['edge' if refs[pos][5] else 'interior'],mask,q)
                for q,left,right in matches:
                    check(labels[left]==0 and labels[right]==q)
                    equal=answers[left][0][j]==answers[right][0][j]
                    check(not equal or masks[left]==masks[right])
                    for tag in ('all',f'q{q}'):
                        row=pairs[k][tag]
                        row['n']+=1
                        row['right']+=int(masks[left]==1 and masks[right]==1<<q)
                        row['same_features']+=int(equal)
                        row['same_mask']+=int(masks[left]==masks[right])

    for i,record in enumerate(b.m.source(root)):
        inputs=list(b.source(record))
        outputs={mode:list(b.answers(inputs,mode,i,model)) for mode in b.MODES}
        for mode,answers in outputs.items():
            check(b.seal(answers)==entry.pop(f'{mode}/{i}'))
        refs=reference(record)
        for mode,answers in outputs.items():
            tally(mode,answers,[r[3] for r in refs],i,refs)
    for part in ('test','r06'):
        for i,r in enumerate(b.partition(folder,part)):
            rows,labels,missing=b.conditional(r)
            answers=list(b.answers(rows,'clean',i,model))
            check([missing,b.seal(answers)]==entry.pop(f'{part}/{i}'))
            unassigned[part]+=missing
            tally(part,answers,labels,i)
    check(not entry)
    for k in groups:
        part=k.split('/')[0]
        if part in b.MODES:
            check(groups[k]['all']['total']==6088 and pairs[k]['all']['n']==328)
        else:
            check(groups[k]['all']['total']=={'test':24355,'r06':168686}[part])
        for row in groups[k].values():
            check(row['total']==row['right']+row['excluded']+row['unknown'])
    return dict(source=SEAL,groups=groups,pairs=pairs,runs=runs,unbound=unassigned,
                comparisons=compare(groups,pairs),criteria={k:quality(v) for k,v in groups.items()})


if __name__=='__main__':
    save('score158b',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
