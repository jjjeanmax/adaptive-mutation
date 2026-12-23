"""Verify the frozen observation streams, all five positions and measured latency."""
from collections import Counter
import json
import sys

from launch_write import HERE, OUTPUT, check, digest, pins, wire
from common45 import AGE
sys.path.insert(0,str(HERE))
from design import grid
from witness import marker, observe, NAMES
sys.path.insert(0,str(HERE.parent/'closed_loop'/'sender'))
from source_history import at_97fc36a


def replay(folder):
    def raw(name):
        return (folder/name).read_bytes()

    index = json.loads(raw('index.json'))
    check(set(index)==set(OUTPUT)|{'prepared.json','code.json'})
    check(all(digest(raw(name))==pin for name,pin in index.items()))
    check(json.loads(raw('code.json'))=={n:digest(r) for n,r in at_97fc36a(pins()).items()})
    check(json.loads(raw('prepared.json'))==dict(mode='full',grid=index['grid.json']))
    design = json.loads(raw('grid.json'))
    check(Counter(map(tuple,design))==Counter(map(tuple,grid())))
    owner,issued,applied = [list(map(json.loads,raw(n+'.jsonl').splitlines()))
                            for n in ('owner','issued','applied')]
    check(len(design)==len(owner)==len(issued)==len(applied))
    data = [raw(n+'.bin') for n in ('left','right')]
    check(all(len(body)==512*len(design) for body in data))
    totals, by_role, by_mode, paired = {}, {}, {}, {}
    longest = {name:0 for name in (*NAMES,'received')}
    for i, (order,event,use) in enumerate(zip(owner,issued,applied)):
        key, dst = order['key'], order['target']
        j, change, swap, mode, _ = design[i]
        obs = event['obs']
        k = obs['key']
        check(k==key and (k!=use['current'])==bool(swap))
        receipt,output = event['grant'],event['output']
        result = event['result']
        start,tick,received = event['begin'],result['tick'],event['received']
        check(start<=order['issued']<=event['signed']<obs['seen']<=output['at']
              <tick<=result['issued']<=received<=use['settled'])
        longest['received'] = max(longest['received'],received-start)
        for tag,exercise in [('answers',True),('default',False)]:
            check(result[tag]==observe(obs,receipt,output,start,tick,exercise=exercise))
        labels = event['labels']
        check(len(set(labels))==2)
        grant = labels[dst ^ (mode in ('order','shared'))]
        block, empty = [body[512*i:512*(i+1)] for body in data]
        check((block==bytes(512)) != (empty==bytes(512)))
        actual = int(block==bytes(512))
        if actual:
            block = empty
        check(actual ^ dst == change)
        expected = 1 if actual==dst else j+1
        check(block[:384]==wire(dict(key=k,product=obs['work']['product'])).ljust(384,b'\0'))
        check(block[400:480].rstrip(b'\0')==(use['current'][3].encode() if swap else b''))
        for rows,targets,kind in (
                (obs['order'],[grant]*2,'order'),
                (obs['use'],[labels[actual ^ (mode=='use')],
                             labels[actual ^ (mode in ('use','split'))]],'use')):
            check(len(rows)==2)
            for idx, (row,target) in enumerate(zip(rows,targets)):
                check(row['key']==key and row['target']==target and row['channel']==kind+str(idx))
                check(start<=row['seen']<tick)
        check(sorted(z['name'] for z in use['writes'])==sorted(NAMES))
        outcomes = {}
        last = use['settled']
        for w in use['writes']:
            method = w['name']
            check(last<=w['start']<=w['end'])
            last = w['end']
            duration = last-start
            longest[method] = max(longest[method],duration)
            binding = key if method in ('before','direct_before') else use['current']
            mark = block[384+NAMES.index(method)]
            check(mark==marker(result['answers'][method],key,binding,
                               start,received,w['start'],exercise=True))
            if swap:
                outcome = 'stale' if mark else 'removed'
            elif not mark:
                outcome = 'held'
            elif mark!=expected:
                outcome = 'wrong'
            else:
                outcome = 'late_correct' if duration>=AGE else 'correct'
            outcomes[method] = outcome
            role = 'q'+str(expected-1)
            for bag,tag in [(totals,method),(by_role,method+'/'+role),
                            (by_mode,method+'/'+mode+'/'+role)]:
                cell = bag.setdefault(tag,Counter())
                cell[outcome] += 1
                cell['late'] += duration>=AGE
        if not swap:
            pair = outcomes['local']+' to '+outcomes['direct_local']
            paired[pair] = paired.get(pair,0)+1
    return dict(calls=len(design),index=digest(raw('index.json')),max_ns=longest,
                totals=totals,by_role=by_role,by_mode_role=by_mode,local_vs_direct=paired)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    for node in ('internal','mtd'):
        report = replay(HERE/node)
        saved = HERE/(node+'.json')
        if sys.argv[1:]:
            with saved.open('xb') as f:
                f.write(json.dumps(report,indent=2,sort_keys=True).encode()+b'\n')
        check(report==json.loads(saved.read_bytes()))
        print(node,report['totals'],report['local_vs_direct'],report['max_ns'])
