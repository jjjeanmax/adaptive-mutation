"""Second pass. Resolve user actions only after prediction files are sealed."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336 as c
from capture336 import check,model,hashed,digest,DEST,SEAL

RULES = model.METHODS+('stable',)


def safe(n,d):
    return n/d if d else None


def masks(row):
    return tuple(1<<int(p>=0.5) for p in row[4])+(row[5],)


def reliability(values):
    bins = [Counter() for _ in range(5)]
    error = 0.
    for y,p in values:
        check(0<=p<=1)
        bins[min(4,int(p*5))].update(n=1,deploy=y,score=p)
        error += (p-y)**2
    n = len(values)
    return dict(n=n,brier=safe(error,n),
                ece=safe(sum(abs(b['score']-b['deploy']) for b in bins),n),bins=bins)


def accuracy(rows,i):
    matrix = defaultdict(Counter)
    for row in rows:
        bit = 1<<row[3]
        mask = masks(row)[i]
        matrix['deploy' if row[3] else 'approve'].update(n=1,correct=int(bit==mask),
             excluded=int(not bit&mask),ambiguous=int(mask==3))
    if i<len(model.METHODS):
        matrix['reliability']=reliability([(r[3],r[4][i]) for r in rows])
    return matrix


def matched(rows,same):
    groups = defaultdict(lambda:[[],[]])
    for row in rows:
        name,stamp,actor,y,scores,stable,card = row
        groups[name,card,actor if same else ''][y].append(row)
    summary = {k:Counter() for k in RULES}
    n = 0
    used = set()
    for key,(a,b) in groups.items():
        for neg,pos in zip(sorted(a,key=lambda x:x[1]),sorted(b,key=lambda x:x[1])):
            left,right = masks(neg),masks(pos)
            direct = left[1]==1 and right[1]==2
            n+=1
            used.add(key[:2])
            for i,k in enumerate(RULES):
                hit = left[i]==1 and right[i]==2
                summary[k].update(both=int(hit),gained=int(hit and not direct),
                    lost=int(not hit and direct),same=int(left[i]==right[i]),
                    reversed=int(left[i]==2 and right[i]==1),
                    uncertain=int(3 in (left[i],right[i])))
    return dict(n=n,cards=len(used),methods=summary)


def metrics(rows):
    return dict(outcomes=len(rows),readers=len({(r[0],r[2]) for r in rows}),
                cards=len({(r[0],r[6]) for r in rows}),
                actions={k:accuracy(rows,i) for i,k in enumerate(RULES)},
                pairs=matched(rows,False),same_reader=matched(rows,True))


def run():
    seal = json.loads(SEAL.read_bytes())
    check(seal['code']==c.pins() and seal==json.loads((DEST/SEAL.name).read_bytes()))
    data = {}
    for name in c.EVAL:
        f = DEST/(name+'.jsonl')
        check(digest(f)==seal['test'][name]['forecasts'])
        rows = {key:(p,scores,mask) for key,p,scores,mask in map(json.loads,f.read_bytes().splitlines())}
        check(len(rows)==seal['test'][name]['counts']['forecasts'])
        data[name] = rows
    out = {}
    pooled = []
    for name in c.EVAL:
        examples,reasons,counts = c.observed(name)
        check(counts==seal['test'][name]['counts'])
        rows = []
        for uid,t,user,card,y in examples:
            _,scores,mask = data[name][uid]
            rows.append((name,t,user,y,scores,mask,card))
        out[name] = dict(counts=counts,observations=reasons,**metrics(rows))
        pooled.extend(rows)
        print(name,len(rows),flush=True)
    out['pooled'] = metrics(pooled)
    return out


if __name__=='__main__':
    out = run()
    path = HERE/'results336.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(out,f,sort_keys=True,indent=2,allow_nan=False)
            f.write('\n')
    check(out==json.loads(path.read_bytes()))
    print('336 verified')
