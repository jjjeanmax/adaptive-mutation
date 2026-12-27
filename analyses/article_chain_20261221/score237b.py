"""Audit two simultaneous-work channels against their own and common clocks."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import live237b as h
import score237 as g
import score235 as v
from live237b import HERE, a, b, s, f, u, prev, check, MODES, SIZES, ARMS
from score233 import percentile2, verify_or_write

LOCK = 'fac0c5e7c43762a437bacbb9898a1aeee4637c7a3d91262c02632642d00a2fe1'
DEST = HERE/'score237b.json'
LINKS = ('pipe','signal')


def load():
    check(a.c.digest(h.DEST)==LOCK)
    data = json.loads(zlib.decompress(b64decode(h.DEST.read_bytes().strip(), validate=True)))
    check(data['pins']==h.pins() and tuple(data['head'])==h.HEAD and tuple(data['row'])==h.ROW)
    check(data['original_delivery'] is data['corporate'] is None and len(data['records'])==576)
    return data['records']


def intersection(rows, joint, old, refs, pairs, first, flags, stats, runs, key):
    """All four present controls, optionally intersected with both prior controls."""
    for cut in ('main','fixed'):
        k = key+'/'+cut
        out = stats[k]
        strict = []
        for i,((d,r,n,pos),ref) in enumerate(zip(rows,refs,strict=True)):
            q = ref[3]
            right = getattr(r,cut)==1<<q
            generated = getattr(r,'sent_'+cut)==1<<q
            both = right and flags[i] and r.selected<joint[i]
            prior = both and r.selected<old[i]
            strict.append((both,prior))
            e = Counter(shared=int(both), historical=int(prior), batched=int(r.hit==3),
                        published_shared=int(generated and d.published<joint[i]),
                        released_shared=int(generated and d.released<joint[i]),
                        arrival_late=int(d.arrived>=joint[i]))
            tags = ['all','q'+str(q),'single' if n==1 else 'multiple']
            if i in first:
                tags.append('first')
            if n>1:
                tags.append('leading' if not pos else 'following')
            for tag in tags:
                out[tag].update(e)
            runs[k][-1][q].update(e)
        for _, left, other, _ in pairs:
            out['pair'].update(shared=int(strict[left][0] and strict[other][0]),
                               historical=int(strict[left][1] and strict[other][1]))


def audit(root):
    past = {k:r for k,r in g.load().items() if k.endswith(('/plain','/split'))}
    records, projections, sealed, alternatives = load(), s.load(), u.load(), prev.load()
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    times = defaultdict(lambda:defaultdict(list))
    serial = 0
    for i,rec in enumerate(f.m.source(root)):
        groups = [len(list(obs)) for _,obs in groupby(f.m.incoming(rec),key=lambda x:x[0])]
        owners = v.timeline(rec)
        refs = v.t.prior.reference(rec)
        pairs,first = v.t.prior.groups(refs)
        for mode in MODES:
            prefix = f'{i}/{mode}'
            options = prev.cap.decode(alternatives.pop(prefix))
            alt = {j for j,x in enumerate(options) if x[2]}
            _,expected = h.prev_run.h.targets(prefix,projections,sealed)
            offset = (i+MODES.index(mode))%len(ARMS)
            order = ARMS[offset:]+ARMS[:offset]
            for repeat in range(2):
                for size in (SIZES[::-1] if repeat else SIZES):
                    batch = {}
                    segment = f'{prefix}/{repeat}/{size}'
                    old = g.old_limits(past,segment,len(refs))
                    for arm in (order[::-1] if repeat else order):
                        channel,base = arm.split('/')
                        key = f'{mode}/{size}/{repeat}/{channel}'
                        run,finish = records.pop(segment+'/'+arm)
                        if base=='group':
                            serial,batch[arm] = g.grouped(run,repeat,size,groups,owners,expected,serial)
                        else:
                            serial,batch[arm] = v.validate(run,base,repeat,size,groups,owners,
                                                          expected,serial)
                        delays = g.previous.check_barrier(run[0],finish,
                                                          'joint' if base=='group' else base)
                        if delays:
                            times[key]['after_barrier'].extend(delays)
                            times[key]['cycle_to_close'].extend(x[1] for x in finish)
                    bounds = [batch[link+'/'+kind] for link in LINKS for kind in v.h.CONTROLS]
                    shared = [min(x[j][1].used for x in bounds) for j in range(len(refs))]
                    for link in LINKS:
                        controls = [batch[link+'/'+kind] for kind in v.h.CONTROLS]
                        key = f'{mode}/{size}/{repeat}/{link}'
                        rows = batch[link+'/group']
                        for cut in ('main','fixed'):
                            runs[key+'/'+cut].append([Counter() for _ in range(6)])
                        flags = v.summarize(rows,controls,refs,pairs,first,alt,times,stats,runs,key)
                        intersection(rows,shared,old,refs,pairs,first,flags,stats,runs,key)
    check(not records and not alternatives and not past and serial==245760)
    for k,out in stats.items():
        check([out[x]['n'] for x in ('all','first','pair','disputed','single')]==
              [6088,93,524,2744,4203])
        check(len(runs[k])==12)
        full = {str(i):row for i,row in enumerate(runs[k]) if all(x['n'] for x in row)}
        check(len(full)==4)
        for name in ('correct','timely','shared','historical'):
            out[name+'_phases'] = [q for q in range(6) if g.previous.qualified(out['q'+str(q)],name)]
            out[name+'_runs'] = [i for i,row in full.items()
                                 if all(g.previous.qualified(x,name) for x in row)]
    for record in times.values():
        record['first_poll'] = [x for x in record['first_poll'] if x>=0]
    latency = {k:{name:[percentile2(vv,50),percentile2(vv,95)] for name,vv in record.items()}
               for k,record in times.items()}
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),rules=a.c.digest(Path(v.__file__)),
                baseline=g.LOCK,stats=stats,runs=runs,doubled_median_p95_ns=latency,
                original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
