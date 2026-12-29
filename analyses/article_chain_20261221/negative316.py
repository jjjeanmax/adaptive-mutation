"""Frozen last-read classifiers and a separate check of pre-existing task purpose."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import routine316 as orders
import controls315 as old
import fit316c as fit
from phase_response_context import ResponseLane, symbol


def announced(request, visible, cutoff):
    keys=('order','recipient','document','version')
    matches=set()
    for entry in visible:
        if entry['received']>=cutoff:
            continue
        if all(entry[k]==request[k] for k in keys):
            matches.add(entry['need'])
    return {'valuation':'cents','replenishment':'pieces'}.get(next(iter(matches))) if len(matches)==1 else None


def value(unit):
    records=json.loads(orders.DOC)
    if unit=='pieces':
        return sum(t-q for q,_,t in records if t>q)
    old.check(unit=='cents')
    return sum(a[0]*a[1] for a in records)


def run():
    model=fit.load()
    trained=old.joint.models()
    table=defaultdict(lambda:defaultdict(Counter))
    by_order=defaultdict(Counter)
    paired=defaultdict(list)
    hashes={}
    for name in ('routine315','routine315b','routine316'):
        file=HERE/(name+'.json')
        hashes[name]=fit.sha(file)
        doc=json.loads(file.read_bytes())
        orderset=name=='routine316'
        if orderset:
            old.check(orders.verify(doc)==120)
        for row in doc['rows']:
            calls=row['calls']
            last=calls[-1]
            point=last['start']
            packet=old.predict(calls,'complete',trained)
            predictions=dict(zip(old.NAMES,packet[:8],strict=True))
            lane=ResponseLane(model)
            for c in calls[:-1]:
                lane.enter(c['start'],c['method'])
                lane.returned(c['finish'],c['start'],c['status'])
            predictions['response']=lane.enter(point,0)[0]
            for group in (name,name+'/'+row['group']):
                for key,code in predictions.items():
                    cell=table[group][key]
                    cell['n']+=1
                    cell['ok' if code==0 else 'unknown' if code==6 else 'wrong']+=1
                    cell[str(code)]+=1
            if orderset:
                guess=announced(row['request'],row['visible'],point)
                proof=row['audit']
                unit=proof['unit']
                old.check(proof['accepted']>point and value(unit)==proof['value'])
                channel=row['group'].split('_')[0]
                out=by_order[channel]
                out['n']+=1
                out['unknown' if guess is None else 'ok' if guess==unit else 'wrong']+=1
                features=tuple(symbol(c['method'],c['status']) for c in calls[:-1])
                paired[proof['block'],row['group']].append((features,unit,guess,predictions['response']))
        print(name,[(k,c['ok'],c['wrong'],c['unknown']) for k,c in table[name].items()])
    out=defaultdict(Counter)
    for (_,group),(a,b) in paired.items():
        old.check(a[0]==b[0] and a[1]!=b[1] and a[3]==b[3])
        cell=out[group.split('_')[0]]
        cell['n']+=1
        cell['both_correct']+=int(a[1]==a[2] and b[1]==b[2])
    old.check(len(paired)==60)
    print(dict(by_order),dict(out))
    result=dict(files=hashes,phases=table,orders=by_order,paired=out)
    path=HERE/'negative316.json'
    if path.exists():
        old.check(json.loads(path.read_bytes())==result)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=2)
            f.write('\n')


if __name__=='__main__':
    run()
