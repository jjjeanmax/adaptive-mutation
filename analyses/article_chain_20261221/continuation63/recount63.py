"""Post-collection recount. The original, intentionally pinned audit63 is unchanged."""
import json
import sys
import audit63 as base
from collections import Counter
from run63 import (HERE, FAULTS, ARMS, check, wire, predict)


def by_view(rows):
    # Distinguish all supplied semantic evidence from the narrower evidence
    # actually used. Do not remove any trials, including duplicated peer data.
    supplied=base.collapse(rows)
    own=[]
    for r in rows:
        index, events=r['key']
        own.append(dict(r, key=(index,tuple(e for e in events if e[0]))))
    used=base.collapse(own)
    grouped={}
    for f in FAULTS:
        part=[r for r in rows if r['fault']==f]
        groups=base.collapse(part)
        unequal=sum(cell[-1] for cell in groups['distribution'] if len(set(cell[1:6]))!=1)
        grouped[f]=dict(n=groups['n'], cells=groups['groups'], unbalanced=unequal,
                        reachable=groups['reachable'])
    check(all(len(set(cell[1:6]))==1 for cell in used['distribution']))
    return dict(supplied=supplied, bound_only=used, by_condition=grouped)


def verify_foreign():
    import gzip
    events=(HERE/'full'/'observed.jsonl.gz').read_bytes()
    n=0
    for line in gzip.decompress(events).splitlines():
        evt=json.loads(line)
        for i,p in enumerate(evt['input']):
            keep=[e for e in p['events'] if e['attempt']==p['attempt']]
            if len(keep)!=len(p['events']):
                n+=1
                for m in ARMS:
                    lab=evt['outputs'][m]['answers'][i]['lab']
                    check(predict(dict(p,events=keep),m,exercise=True)==lab)
    check(n==225)
    return n


def full():
    rows=base.replay('full')
    selected=[r for r in rows if r['chosen']]
    data=dict(base.evaluate(rows),selected=base.evaluate(selected),
              control=base.evaluate([r for r in rows if not r['chosen']]),
              preparation_median_ns=base.median(r['preparation'] for r in rows[::2]))
    data['fault']={f:base.table([r for r in selected if r['fault']==f]) for f in FAULTS}
    data['matrix']={f'{i}>{j}':base.table([r for r in selected if (r['prior'],r['current'])==(i,j)
                                       and r['truth']!='q0']) for i,j in base.product_indices()}
    data['order']={str(i):{m:base.table([r for r in rows if r['judged'][m]['slot']==i])[m]
                           for m in ARMS} for i in range(len(ARMS))}
    check(all(r['n']==72 for row in data['matrix'].values() for r in row.values()))
    split=by_view([r for r in selected if r['truth']!='q0'])
    check(split['supplied']==data['selected']['mismatch_groups'])
    data['original_balance_check']=all(not r['unbalanced'] for r in split['by_condition'].values())
    data['recount']=split
    data['foreign_records_omitted_same_answers']=verify_foreign()
    def joint(r,m):
        obs=r['judged'][m]
        if obs['excluded']:
            return 'excluded'
        return 'timely' if obs['timely'] else 'late' if obs['right'] else 'uncertain'
    data['transfers']={x+'_'+y:dict(Counter(joint(r,x)+'_'+joint(r,y) for r in selected))
                       for x,y in [('last','versioned'),('versioned','strict'),('registry','versioned')]}
    return data


if __name__=='__main__':
    data={'smoke':base.summary('smoke'),'full':full()}
    path=HERE/'recount.json'
    if sys.argv[1:]==['--record']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(data,f,sort_keys=True,indent=2)
            f.write('\n')
    check(wire(data)==wire(json.loads(path.read_bytes())))
    print('Replayed both captures and every decision on the original cut.')
    print('Raw balance condition met:',data['full']['original_balance_check'])
    print('All roles met both thresholds:',data['full']['passes'])
