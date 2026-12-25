"""Count missed, late and incorrect deliveries separately at the owner checkpoint."""
from collections import Counter,defaultdict
from pathlib import Path
import random
import sys
import local139f as trial
import score139 as s
import score139b as b
from score139 import p, read, HERE, check, digest, save, reference, m
from phase_request_history import ALL, LIMIT
from score130 import clock_summary

PIN = '681ccad288f90fc97f9154cea64a9220b4b8703dc08d3832b097092008a1ed5b'


def packets():
    check(digest(HERE/(trial.NAME+'.json'))==PIN)
    data = read(trial.NAME)
    check(data['seed']==trial.SEED)
    for name,pin in data['files'].items():
        check(pin==digest((p.LAB if name.startswith('phase_') else HERE)/name))
    return data['runs']


def audit(row,first,expected):
    order,control,end,cut,hit,received,used,sent,mask = row
    check(all(type(n) is int for n in row))
    check(order==first and control>0 and 0<=cut<=received<=end and hit in (0,1))
    check(sent>=0 and mask==expected and (not hit or sent<=received))
    check(used==(mask if hit and received<LIMIT else ALL))


def score(root):
    p.provenance(root)
    tape = s.tape()
    times = packets()
    prev = b.packets()
    rng = random.Random(trial.SEED)
    by_size = {}
    seen = set()
    for n in (1,256):
        stats = defaultdict(Counter)
        costs = defaultdict(list)
        for i,r in enumerate(m.source(root)):
            ref = reference(r)
            key = f'{n}/{i}'
            seen.add(key)
            rows = p.unpack(times[key])
            pred = s.decode(tape[f'r08b/clean/{i}'],0,len(rows))
            for x,row,ans,old in zip(ref,rows,pred,p.unpack(prev[key]),strict=True):
                audit(row,rng.getrandbits(1),ans[1])
                order,control,end,cut,hit,received,used,sent,mask = row
                q = x[3]
                for label in ('all','phase/'+str(q),'order/'+str(order)):
                    cell = stats[label]
                    cell['n'] += 1
                    cell['prior_stale'] += int(old[7]!=ALL and old[5]>=old[2])
                    cell['stale'] += int(used!=ALL and received>=end)
                    cell['miss'] += int(not hit)
                    cell['right'] += int(used==1<<q and received<end)
                    cell['paired'] += int(used==1<<q and received<min(control,end,LIMIT))
                    cell['excluded'] += int(not used&(1<<q))
                    cell['unknown'] += int(used==ALL)
                for k,v in (('end',end),('control',control),('delta',end-control),('sent',sent),
                            ('checkpoint',cut),('decision',received)):
                    costs[k].append(v)
        check(stats['all']['n']==6088)
        by_size[n] = dict(counts=stats,ns={k:clock_summary(v) for k,v in costs.items()})
    check(seen==set(times))
    return dict(pins=[PIN,digest(Path(__file__)),b.PIN],timing=by_size)


if __name__=='__main__':
    data = score(Path(sys.argv[1]))
    for k,d in data['timing'].items():
        print(k,d['counts']['all'],{x:v['median_pair'] for x,v in d['ns'].items()})
    save('result139f',data,sys.argv[2:])
