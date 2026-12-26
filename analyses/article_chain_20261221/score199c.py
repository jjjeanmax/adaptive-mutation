"""Audit integrated calls against three immutable projections and the labels."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import stream199 as live
import score199b as b
from score199 import c, digest, HERE, check, save, reference, phase_gate, groups
from score198 import unpack, count

SEAL = '714de2b7dba5b9ee004d0e4b2829b51d1cd93112ccda7117eff4a37335e08840'


def release(pair, mode):
    x,y = pair
    if mode=='missing':
        return x|y
    return y if mode=='inverse' else x


def timing(cell,rows,masks,batches):
    total = 0
    free = 0
    for (issued,used,end),(at,batch) in zip(rows,batches,strict=True):
        check(0<=issued<=used<=end)
        for j,_,_ in batch:
            total = (67*total+masks[j])%2147483647
        start = max(at,free)
        free = start+end
        cell.update(n=1,requests=len(batch),within=int(used<250_000_000),
                    projected=int(start+used<at+250_000_000),equal=int(issued==used))
        cell['max_use_ns'] = max(cell['max_use_ns'],used)
        cell['max_issue_ns'] = max(cell['max_issue_ns'],issued)
    return total


def report(root):
    check(digest(HERE/'stream199.json')==SEAL)
    doc = c.read('stream199')
    check(doc['pins']==live.pins())
    prior = c.read('sealed197b')
    check(digest(HERE/'sealed199b.json')==b.SEAL)
    source = c.read('sealed199b')
    check(source['pins']==b.p.pins())
    baseline = b.s.p.baseline()
    scores = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    pairs = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(Counter)
    for i,rec in enumerate(c.model.b.m.source(root)):
        refs = reference(rec)
        matched,first = groups(refs)
        batches = c.r.batches(c.model.b.m.incoming(rec))
        for mode in ('single','bursts'):
            key = f'{mode}/{i}'
            path = 'r08b/'+key
            base = baseline[path]
            stable = {j:v for j,_,_,v in source['records'][path] if v!=63}
            earlier = tuple(zip(*(unpack({'masks':v},len(refs))
                                   for v in prior['records'][key]['columns']),strict=True))
            for cond in live.CONDITIONS:
                tag = mode+'/'+cond
                record = doc['records'].pop(f'{key}/{cond}')
                original,preference,actual = (unpack({'masks':v},len(refs))
                                               for v in record['columns'])
                times = live.p.saved.a.c.p.p.unpack(record['times'])
                check(timing(clocks[tag],times,actual,batches)==record['total'])
                changes[tag].update(status_faults=record['faults'])
                for j,ref in enumerate(refs):
                    q = ref[3]
                    target = 1<<q
                    check(original[j]==release(earlier[j],cond))
                    check(preference[j]==release(base[j],cond))
                    expected = stable.get(j,preference[j])
                    if cond in ('true','missing','inverse'):
                        check(actual[j]==expected)
                    if cond=='absent_code':
                        check(actual[j]==preference[j])
                    hit = count(actual[j],target)
                    for name in ('all',f'q{q}'):
                        scores[tag][name].update(hit)
                    if ref[5]:
                        scores[tag]['boundary'].update(hit)
                    if j in first and q:
                        scores[tag]['first'].update(hit)
                    if actual[j]!=preference[j]:
                        check(preference[j]==63 and actual[j].bit_count()==1)
                        scores[tag]['added'].update(hit)
                    changes[tag].update(delta=int(actual[j]!=expected),
                        gained=int(expected!=target==actual[j]),
                        lost=int(expected==target!=actual[j]))
                for q,l,r,m in matched:
                    for k in ('all',f'q{q}/{m}'):
                        pairs[tag][k].update(n=1,both=int(actual[l]==1 and actual[r]==1<<q))
    check(not doc['records'])
    for k,cell in scores.items():
        check(cell['all']['n']==6088 and clocks[k]['n']==5120)
    return dict(seal=SEAL,counts=scores,changes=changes,local=clocks,pairs=pairs,
                phase_only={k:phase_gate(v) for k,v in scores.items()},
                external_incidents=None,received_before_use=None)


if __name__ == '__main__':
    save('score199c',report(Path(sys.argv[1])),sys.argv[2:])
