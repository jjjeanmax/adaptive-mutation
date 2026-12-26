"""Score immutable forecasts under arbitrary independent reply faults."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict197b as p
from score197 import count, unpack, phase_gate, check, c, saved, save, digest, HERE

SEAL = 'fe8696e467c05b67cfe756a86e612ec840d8618c7a270c6fccc26508b4df4388'


def variants(a,b):
    yield 'truthful',a
    yield 'inverted',b
    yield 'missing',bytes(x|y for x,y in zip(a,b,strict=True))
    index = next((j for j,(x,y) in enumerate(zip(a,b,strict=True)) if x!=y),len(a))
    yield 'first',a[:index]+b[index:index+1]+a[index+1:]


def adverse(a,b,truth):
    # The union may itself equal one of the masks. No other outcome is possible.
    return dict(n=1, correct=int(a==b==truth), excluded=int(not (a & b & truth)),
                question=int(a!=b), can_lose=int(a==truth and b!=truth),
                can_exclude=int(bool(a&truth) and not b&truth))


def score_clock(cell,groups,rows,expected):
    total = 0
    free = 0
    for j,((at,batch),(formed,issued,used,end)) in enumerate(zip(groups,rows,strict=True)):
        check(0<=formed<=issued<=used<=end)
        for pos,_,_ in batch:
            total = (67*total+expected[pos])%2147483647
        start = max(at,free)
        free = start+end
        cell.update(n=1,requests=len(batch),formed_ns=formed,issued_ns=issued,
                    used_ns=used,update_ns=end-used,within_250ms=int(used<250_000_000),
                    within_250ms_queued=int(start+used<at+250_000_000),
                    equal=int(issued==used))
        cell['max_use_ns']=max(cell['max_use_ns'],used)
        if j+1<len(groups):
            to = groups[j+1][0]
            check(at<to)
            cell.update(gaps=1,used_before=int(at+used<to),closed_before=int(at+end<to),
                        queued_used_before=int(start+used<to),queued_closed_before=int(free<to))
    return total


def report(root):
    check(digest(HERE/'sealed197b.json')==SEAL)
    doc = c.read('sealed197b')
    check(doc['pins']==p.pins())
    prior = c.read('sealed197')['records']
    counts = defaultdict(lambda:defaultdict(Counter))
    local = defaultdict(Counter)
    runs = defaultdict(Counter)
    for i,tag,groups,tape,refs,matched,missing in saved.verified(root):
        if not tag.endswith('/256') or tag.startswith('clean/'):
            continue
        mode = tag.split('/')[0]
        key = f'{mode}/{i}'
        record = doc['records'].pop(key)
        a,b = (unpack({'masks':x},len(refs)) for x in record['columns'])
        check(a==unpack(prior[key+'/absent/trust'],len(refs)))
        check(all(missing[j] or x==y for j,(x,y) in enumerate(zip(a,b,strict=True))))
        times=saved.a.c.p.p.unpack(record['times'])
        check(score_clock(local[mode],groups,times,a)==record['total'])
        for name, masks in variants(a,b):
            cell = counts[mode+'/'+name]
            for j,(row,value) in enumerate(zip(refs,masks,strict=True)):
                q = row[3]
                mark = count(value,1<<q)
                for label in ('all',f'q{q}','boundary' if row[5] else 'interior'):
                    cell[label].update(mark)
                runs[key+'/'+name].update(mark)
            for q,left,right in matched:
                for k in ('pairs',f'pairs_q{q}'):
                    cell[k].update(n=1,both=int(masks[left]==1 and masks[right]==1<<q))
        cell = counts[mode+'/worst']
        for row,x,y in zip(refs,a,b,strict=True):
            q = row[3]
            v = adverse(x,y,1<<q)
            for label in ('all',f'q{q}'):
                cell[label].update(v)
    check(not doc['records'])
    margins = {}
    for key,cell in counts.items():
        check(cell['all']['n']==6088)
        margins[key] = [dict(short=max(0,(4*v['n']+4)//5-v['correct']),
                             excess=max(0,v['excluded']-v['n']//20))
                        for v in (cell[f'q{i}'] for i in range(6))]
    earlier = c.read('replay186')['scores']
    delta = {}
    for mode in ('single','bursts'):
        check(local[mode]['n']==5120 and local[mode]['gaps']==5108)
        ref = earlier[mode+'/no_object']
        delta[mode] = {k:dict(correct=v['correct']-ref[k]['right'],
                              excluded=v['excluded']-ref[k]['excluded'])
                       for k,v in counts[mode+'/truthful'].items() if k.startswith('q')}
    return dict(forecasts=SEAL, scores=counts, by_run=runs, local=local,
                phase_only={k:phase_gate(cell) for k,cell in counts.items()},
                delta_from_186=delta, deficits=margins, real_incidents=None,
                decision_deadline=None)


if __name__ == '__main__':
    save('score197b',report(Path(sys.argv[1])),sys.argv[2:])
