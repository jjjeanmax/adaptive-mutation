"""Report incident-level results after confirming the prediction digest."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

import capture156 as cap
from capture156 import base,pc,TP,FP,check,HERE
from guide import fractional
from score148 import decisions,pairs,compare

DIGEST = '34c720423c361e851d0b3c37fd294e41e2359bb56da34f6df08c453012c89e43'


def confusion(data,feature):
    local = base.group_counts(data,feature)
    counts = defaultdict(lambda:[0,0])
    for key,label in data.items():
        counts[feature[key]][label]+=1
    return dict(local=base.groups_report(local), global_tp=fractional(counts,1,0),
                global_bp=fractional(counts,0,1))


def evaluate(obs, labels, scores, guards):
    check(set(labels)==set(obs),'case coverage')
    previous = json.loads((HERE/'score148.json').read_bytes())
    summary = {}
    for split in ('control','test'):
        chosen = [k for k in sorted(obs) if base.sample(k[0])==split]
        data = {k:int(labels[k]==TP) for k in chosen if labels[k]!=FP}
        keys = {k:obs[k][0].signature for k in data}
        metrics = {m:base.metrics(data,pred,scores['plain']) for m,pred in scores.items()}
        earlier = previous[split]
        check(metrics['plain']==earlier['metrics']['base'],'different baseline')
        collisions = {}
        for j,name in enumerate(cap.VIEWS[:4]):
            view = {k:(keys[k],obs[k][0].features()[j]) for k in data}
            collisions[name] = confusion(data,view)
        check(collisions['plain']['local']==earlier['groups']['base'],'different pairs')
        tests = {name:compare(metrics['typed'],metrics[name]) for name in cap.VIEWS[:3]}
        root = {k:g[0] for k,g in guards.items() if k in data}
        loss = {}
        for col,m in enumerate(('hidden','empty'),1):
            blind = {k:pc.verdict(*scores[m][k][:2]) for k in data}
            aware = {k:guards[k][col] for k in data}
            unannounced,declared = (decisions(s,data,root) for s in (blind,aware))
            check(not declared['new_tp'] and not declared['new_bp'],'unsafe completion')
            loss[m] = dict(changed_input=sum(obs[k][0]!=obs[k][col] for k in data),
                           affected=sum(obs[k][0].counts!=obs[k][col].counts for k in data),
                           unannounced=unannounced,announced=declared)
        matched = pairs(data,keys,scores)
        check(matched['total']==earlier['pairs']['total'],'changed matching')
        summary[split] = dict(all=len(chosen),labels=Counter(labels[k] for k in chosen),
            metrics=metrics,collisions=collisions,comparisons=tests,pairs=matched,loss=loss,
            improved=all(all(t.values()) for t in tests.values()))
    return dict(projections_sha256=DIGEST,results=summary,
                met=all(s['improved'] for s in summary.values()))


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'arguments')
    check(json.loads(cap.LOCK.read_bytes())['predictions_sha256']==DIGEST,'not frozen')
    result = evaluate(*cap.run(Path(sys.argv[1])))
    blob = json.dumps(result,sort_keys=True,indent=2)+'\n'
    path = HERE/'score156.json'
    if sys.argv[2:]:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(blob)
    check(path.read_text(encoding='utf8')==blob,'different report')
    print(result['met'])
