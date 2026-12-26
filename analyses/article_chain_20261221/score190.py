"""Verify the frozen clock log, all independent read results and per-phase gates."""
from hashlib import sha256
from pathlib import Path
from random import Random
import sys
import capture190 as run
from capture190 import a, c, check, HERE, digest, save, NAMES, LIVE
from score182 import check_results
from score179t import matching, reference
from score190_order import validate
import score189 as baseline

TIME = 'd0dc7ea82ed307e8b1178d3b9fefcb8d10ecd08094a2cf4c57c03c7fad08a05f'
CONTROLS = (0,2,4)


def verify_group(rng, seq, arms, items, gen, first, size, issued):
    order = list(range(5))
    rng.shuffle(order)
    check(seq==order and len(arms)==5 and arms[1][2]==arms[3][2])
    for k in order:
        gen += 1
        arm,back,payload,early,results = arms[k]
        head,rows = arm
        check(len(rows)==len(items) and len(payload)==(len(items) if k in LIVE else 0))
        check_results(items,results,gen,first,size)
        first += len(items)
        check(all(t is None or type(t) is int and t%100==0 for t in head))
        check(all(t is None or type(t) is int and t%100==0 for z in rows for t in z[:10]))
        check(head[3]==0)
        if k in LIVE:
            check(type(back) is int and back%100==0)
            check(head[4]<=back<=head[0]<=head[7]<=head[2]<=head[1])
            validate(k,arm,2,payload,back)
            issued[k].update(bytes(payload))
        else:
            check(back is None)
            validate(k,arm,0,(63,)*len(items))
        check(early is None)
    return gen,first


def verified(root):
    check(digest(HERE/'times190.json')==TIME)
    a.c.p.p.provenance(root)
    doc,seals = c.read('times190'),run.forecasts()
    check(doc['forecasts']==run.old.SEAL and doc['pins']==run.pins()
          and doc['seed']==run.SEED and tuple(doc['names'])==NAMES
          and doc['sqlite']==a.SOURCES and doc['dll']==run.LIBRARY and doc['object']==run.old.OBJECT
          and doc['legacy']==run.old.LIBRARY and doc['previous']==run.prev.LIBRARY)
    rng,gen,first = Random(run.SEED),5,6
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.r.batches(c.model.b.m.incoming(rec))
        refs = reference(rec)
        matches = list(matching(refs,False))
        for mode in c.MODES:
            lost = tuple(c.r.losses(len(refs),mode,i))
            expected = run.expected(seals,mode,i)
            for n in a.SIZES:
                tag = f'{mode}/{n}'
                tape = a.c.p.p.unpack(doc['batches'].pop(f'{tag}/{i}'))
                issued = {k:sha256() for k in LIVE}
                for (_,items),(seq,arms) in zip(groups,tape,strict=True):
                    gen,first = verify_group(rng,seq,arms,items,gen,first,n,issued)
                check([issued[k].hexdigest() for k in LIVE]==expected)
                yield i,tag,groups,tape,refs,matches,lost
    check((gen,first)==(5+5120*30,6+6088*30) and not doc['batches'])


def report(root):
    # 'bound' is the serial arm from 189, 'direct' uses distinct cursors.
    return baseline.report(root,source=verified,time=TIME)


if __name__=='__main__':
    save('score190',report(Path(sys.argv[1])),sys.argv[2:])
