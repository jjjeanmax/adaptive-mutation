"""Join the sealed choices to strictly subsequent recorded service use."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture324 as t


def binary(rows,j):
    n = len(rows)
    cm = [[0,0],[0,0]]
    brier = 0.0
    for _,_,_,_,p,y in rows:
        prob = p[j]
        brier += (prob-y)**2
        cm[y][int(prob>=0.5)] += 1
    return dict(n=n,observed_by_predicted=cm,correct=cm[0][0]+cm[1][1],
                brier=round(brier/n,8) if n else None)


def paired(rows,same_reader=False):
    cells = defaultdict(lambda:[[],[]])
    for row in rows:
        at,user,card,v,p,y = row
        key = (card,user) if same_reader else card
        cells[key][y].append(row)
    result = Counter()
    ceilings = {k:defaultdict(Counter) for k in t.RULES}
    for _,(neg,pos) in cells.items():
        for left,right in zip(sorted(neg),sorted(pos)):
            result['pairs'] += 1
            result['same_reader'] += left[1]==right[1]
            result['prior_differs'] += left[3][2]!=right[3][2]
            result['prior_only_positive'] += left[3][2]<right[3][2]
            result['invitation_differs'] += left[3][3]!=right[3][3]
            for j,name in enumerate(t.RULES):
                a,b = left[4][j],right[4][j]
                result[name+'_both'] += a<0.5<=b
                result[name+'_reversed'] += b<0.5<=a
                result[name+'_ordered'] += a<b
                result[name+'_tied'] += a==b
                for item in (left,right):
                    ceilings[name][tuple(t.keys(item[3])[j])][item[-1]] += 1
    for name,c in ceilings.items():
        result[name+'_best_individual'] = sum(max(counts.values()) for counts in c.values())
    result['pairs'] += 0
    return dict(result)


def score(root,name,seal):
    p = t.local_path(root,name)
    t.check(t.digest(p)==seal['sha256'])
    predictions = {}
    for line in p.read_bytes().splitlines():
        k,at,user,card,v,ps = json.loads(line)
        t.check(k not in predictions and len(ps)==len(t.RULES) and all(0<u<1 for u in ps))
        predictions[k] = (at,user,card,tuple(v),ps)
    samples,counts,y = t.scans(root,name,True)
    t.check(counts==seal['counts'] and samples.keys()==predictions.keys()==y.keys())
    rows,unknown = [],Counter()
    for k,data in predictions.items():
        t.check(data[:4]==samples[k])
        if type(y[k]) is int:
            rows.append((*data,y[k]))
        else:
            unknown[y[k]] += 1
    t.check(len(rows)+sum(unknown.values())==counts['get_mr'])
    return dict(confirmed=len(rows),unresolved=unknown,unbound=counts['not_bound'],
                with_prior=sum(r[3][2] for r in rows),with_invitation=sum(r[3][3] for r in rows),
                single={rule:binary(rows,j) for j,rule in enumerate(t.RULES)},
                pairs=paired(rows),same_reader=paired(rows,True))


def run(root):
    seal = json.loads(t.SEAL.read_bytes())
    t.check(seal['pins']==t.pins() and seal['manifest']==t.digest(t.MOLE/'upstream_manifest.json'))
    results = {}
    for name in t.NAMES[1:]:
        data = results[name] = score(root,name,seal['forecasts'][name])
        print(name,data['confirmed'],data['pairs'].get('pairs'),
              [(d['correct'],d['brier']) for d in data['single'].values()],flush=True)
    ready = all(d['pairs']['pairs'] and d['single']['prior']['brier']<d['single']['own']['brier']
                and d['pairs']['prior_both']>=d['pairs']['own_both'] for d in results.values())
    results['continue_on_same_signal'] = bool(ready and any(
        d['pairs']['prior_both']>d['pairs']['own_both'] for d in results.values()))
    dest = HERE/'scores324.json'
    if dest.exists():
        t.check(results==json.loads(dest.read_bytes()))
    else:
        with dest.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(results,indent=2,sort_keys=True),file=f)


if __name__=='__main__':
    run(Path(sys.argv[1]))
