"""Audit byte-exact receipts and project local service times on the archived clock."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import stream200 as live
import score199c as previous
from score200b import check,c,HERE,digest,save,firsts,archives,reference,b,variant,revised
from score138 import UNIT
from score198 import count, unpack

SEAL = 'fdf4ee727e367045eb4da040a6b7f5f66ae4ae9df49c8430b1c30b9716e06eba'


def project(times,batches,masks,total):
    free = 0
    elapsed = {}
    for (issue,used,ack,end),(tick,batch) in zip(times,batches,strict=True):
        check(0<=issue<=used<=ack<=end)
        start = max(tick,free)
        free = start+end
        for j,_,_ in batch:
            check(j not in elapsed)
            elapsed[j] = start-tick+used
            total = (67*total+masks[j])%2147483647
    check(len(elapsed)==len(masks))
    return elapsed,total


def score(root):
    check(digest(HERE/'stream200.json')==SEAL and digest(HERE/'stream199.json')==previous.SEAL)
    doc = c.read('stream200')
    check(doc['pins']==live.pins())
    prior = c.read('stream199')
    check(prior['pins']==previous.live.pins())
    base = b.p.baseline()
    prefixes,changes = (c.read(k)['records'] for k in ('sealed200','sealed200b'))
    counts = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    seq = total = 0
    for i,rec in enumerate(archives.m.source(root)):
        refs = reference(rec)
        first = firsts(rec,refs)
        raw = archives.m.incoming(rec)
        batches = c.r.batches(raw)
        for m,mode in enumerate(('single','bursts')):
            key = f'r08b/{i}'
            old = base[f'r08b/{mode}/{i}']
            prefix = revised(old,prefixes[key],m,1)
            pred = variant(changes[key],old,m,prefix,'agreed')
            for cond in live.CONDITIONS:
                tag = f'{mode}/{cond}'
                k = f'{mode}/{i}/{cond}'
                row = doc['records'].pop(k)
                check(seq==row['first'] and seq+len(batches)==row['last'])
                seq = row['last']
                estimate,actual = (unpack({'masks':v},len(refs)) for v in row['columns'])
                check(estimate==unpack({'masks':prior['records'].pop(k)['columns'][2]},len(refs)))
                times = live.p.saved.a.c.p.p.unpack(row['times'])
                delay,total = project(times,batches,actual,total)
                check(total==row['total'])
                delays[tag].extend(t[1] for t in times)
                cell = counts[tag]
                for j,(value,prev,ref) in enumerate(zip(actual,estimate,refs,strict=True)):
                    if cond in ('true','missing','inverse'):
                        check(value==previous.release(pred[j],cond))
                    if cond=='absent_code':
                        check(value==prev)
                    q = ref[3]
                    target = 1<<q
                    hit = count(value,target)
                    slack = ref[1]-ref[0]
                    before = delay[j]*UNIT < slack
                    keys = ['all',f'q{q}']
                    if j in first:
                        keys.extend(('first',f'first_q{q}'))
                    for k in keys:
                        v = cell[k]
                        v.update(hit)
                        v.update(possible=int(slack>0),projected=int(before),
                                 projected_correct=int(before and value==target),
                                 local_250=int(delay[j]<250000000),
                                 added=int(value==target and prev!=target),
                                 lost=int(value!=target and prev==target),
                                 new_exclusion=int(bool(prev&target) and not value&target))
    check(seq==61440 and not doc['records'] and not prior['records'])
    stats = {}
    for tag,d in delays.items():
        d.sort()
        cell = counts[tag]
        check(len(d)==5120 and cell['all']['n']==6088 and cell['first']['n']==90)
        stats[tag] = dict(groups=len(d),within=sum(t<250000000 for t in d),
                          p50_ns=d[2559],p95_ns=d[4863],max_ns=d[-1],
                          phase_only=previous.phase_gate(cell),
                          robust=not cell['all']['new_exclusion'] and all(previous.phase_gate(cell)),
                          projected=[int(5*cell[f'q{q}']['projected_correct']>=4*cell[f'q{q}']['n'])
                                     for q in range(6)])
    return dict(seal=SEAL,groups=seq,checksum=total,counts=counts,stats=stats,
                external_incidents=None,received_before_real_use=None)


if __name__ == '__main__':
    save('score200c',score(Path(sys.argv[1])),sys.argv[2:])
