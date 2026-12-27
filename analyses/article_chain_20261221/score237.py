"""Audit shared reads and the exact positions of both numerical controls."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import live237 as h
import score235 as v
import score236c as previous
from live237 import HERE, a, b, s, t, f, u, check, MODES, SIZES, ARMS, LIMIT, UNKNOWN
from score233 import passed, percentile2, verify_or_write

LOCK = '1df6aa63813685389d80f53463b18a8df59752a85a87ce9204692e98880e28eb'
DEST = HERE/'score237.json'


def load():
    check(a.c.digest(h.DEST)==LOCK)
    data = json.loads(zlib.decompress(b64decode(h.DEST.read_bytes().strip(), validate=True)))
    check(data['pins']==h.pins() and tuple(data['head'])==h.HEAD and tuple(data['row'])==h.ROW)
    check(data['original_delivery'] is data['corporate'] is None and len(data['records'])==576)
    return data['records']


def check_read(row, header, size, prior_hit):
    """The first successful probe validates the entire vector, once."""
    r, d = row, header
    check(d.arrived <= r.begin <= r.half <= r.ready <= r.used <= r.done)
    if prior_hit is not None:
        check(r.hit==3 and r.probe1==r.probe2==-1 and r.selected==prior_hit<=r.begin)
        return prior_hit
    check(r.hit in (0,1,2) and r.half<=r.probe1<=r.ready)
    if r.hit==1:
        check(r.selected==r.probe1 and r.probe2==-1)
    else:
        if size==65536:
            check(r.probe1<=r.probe2<=r.ready)
        else:
            check(r.ready<=r.probe2<=r.used)
        check(r.selected==(r.probe2 if r.hit==2 else -1))
    if r.hit:
        check(d.published<=r.selected<=r.used)
        return r.selected
    return None


def grouped(run, repeat, size, groups, owners, expected, serial):
    logs, bins = run
    width = len(zlib.compress(b.z.BODY[:size]))
    totals = Counter()
    flat = []
    for (header, entries), n in zip(logs, groups, strict=True):
        check(all(type(x) is int for x in header) and len(entries)==n)
        d = v.Head(*header)
        serial += 1
        check(d.serial==serial and d.arrived>=0)
        check(0<=d.sent==d.closed<=d.issued<=d.bound<=d.chosen<=d.published<=d.released)
        prior, hit = d.arrived, None
        for row in (reversed(entries) if repeat else entries):
            check(all(type(x) is int for x in row) and prior<=row[4])
            hit = check_read(v.Row(*row),d,size,hit)
            prior = row[11]
        for j, entry in enumerate(entries):
            r = v.Row(*entry)
            idx = len(flat)
            forecast = expected[idx]
            check(r.owner==owners[idx][0]==r.source and r.length==width)
            check((r.sent_main,r.sent_fixed)==forecast)
            check((r.main,r.fixed)==(forecast if r.hit and r.used<LIMIT else UNKNOWN))
            totals[j,(r.main,r.fixed)] += r.length
            flat.append((d,r,n,n-1-j if repeat else j))
    check(len(flat)==len(expected)==len(owners))
    check(sorted([j,*pair,value] for (j,pair),value in totals.items())==bins)
    return serial,flat


def extra(rows, controls, old, refs, pairs, first, flags, stats, runs, key):
    """Two additional deadlines; neither can increase success."""
    tags = ('parts_limit','old_limit')
    for cut in ('main','fixed'):
        k = key+'/'+cut
        g = stats[k]
        strict = []
        for i,((_,r,n,pos),ref) in enumerate(zip(rows,refs,strict=True)):
            q = ref[3]
            limit = controls[2][i][1].used
            right = getattr(r,cut)==1<<q
            ok = right and flags[i]
            vector = (ok and r.selected<limit, ok and r.selected<old[i])
            strict.append(vector)
            entry = Counter(dict(zip(tags,map(int,vector),strict=True)))
            entry.update(batched=int(r.hit==3),batched_correct=int(ok and r.hit==3))
            group = ['all','q'+str(q),'single' if n==1 else 'multiple']
            if i in first:
                group.append('first')
            if n>1:
                group.append('following' if pos else 'leading')
            for name in group:
                g[name].update(entry)
            runs[k][-1][q].update(entry)
        for _, left, other, _ in pairs:
            g['pair'].update({name:int(strict[left][j] and strict[other][j])
                              for j,name in enumerate(tags)})


def old_limits(past,prefix,count):
    both = []
    for arm in t.CONTROLS:
        (logs,_),finish = past.pop(prefix+'/'+arm)
        check(finish is None)
        both.append([v.Row(*row).used for _,rows in logs for row in rows])
    check(len(both[0])==len(both[1])==count)
    return list(map(min,*both))


def audit(root):
    past = {k:r for k,r in previous.load().items() if k.endswith(('/plain','/split'))}
    records, projections, sealed, alternatives = load(), s.load(), u.load(), b.prev.load()
    stats = defaultdict(lambda:defaultdict(Counter))
    runs = defaultdict(list)
    times = defaultdict(lambda:defaultdict(list))
    serial = 0
    for i,rec in enumerate(f.m.source(root)):
        groups = [len(list(g)) for _,g in groupby(f.m.incoming(rec),key=lambda x:x[0])]
        owners = v.timeline(rec)
        refs = t.t.prior.reference(rec)
        pairs,first = t.t.prior.groups(refs)
        for mode in MODES:
            prefix = f'{i}/{mode}'
            options = b.prev.cap.decode(alternatives.pop(prefix))
            alt = {j for j,x in enumerate(options) if x[2]}
            _, expected = h.h.targets(prefix,projections,sealed)
            offset = (i+MODES.index(mode)) % len(ARMS)
            order = ARMS[offset:]+ARMS[:offset]
            for repeat in range(2):
                for size in (SIZES[::-1] if repeat else SIZES):
                    batch = {}
                    segment = f'{prefix}/{repeat}/{size}'
                    old = old_limits(past,segment,len(refs))
                    for arm in (order[::-1] if repeat else order):
                        key = f'{mode}/{size}/{repeat}/{arm}'
                        run,finish = records.pop(segment+'/'+arm)
                        if arm=='group':
                            serial,batch[arm] = grouped(run,repeat,size,groups,owners,expected,serial)
                        else:
                            original = 'split' if arm=='parts' else arm
                            serial,batch[arm] = v.validate(run,original,repeat,size,groups,owners,
                                                          expected,serial)
                        label = 'joint' if arm not in h.CONTROLS else arm
                        delays = previous.check_barrier(run[0],finish,label)
                        if delays:
                            times[key]['after_barrier'].extend(delays)
                            times[key]['cycle_to_close'].extend(x[1] for x in finish)
                    controls = [batch[k] for k in h.CONTROLS]
                    for arm in ARMS[3:]:
                        key = f'{mode}/{size}/{repeat}/{arm}'
                        for cut in ('main','fixed'):
                            runs[key+'/'+cut].append([Counter() for _ in range(6)])
                        flags = v.summarize(batch[arm],controls[:2],refs,pairs,first,alt,
                                            times,stats,runs,key)
                        extra(batch[arm],controls,old,refs,pairs,first,flags,stats,runs,key)
    check(not records and not alternatives and not past and serial==245760)
    for k,g in stats.items():
        check([g[x]['n'] for x in ('all','first','pair','disputed','single')]==
              [6088,93,524,2744,4203])
        check(len(runs[k])==12)
        full = {str(i):row for i,row in enumerate(runs[k]) if all(x['n'] for x in row)}
        check(len(full)==4)
        for name in ('correct','timely','parts_limit','old_limit'):
            g[name+'_phases'] = [q for q in range(6) if previous.qualified(g['q'+str(q)],name)]
            g[name+'_runs'] = [i for i,row in full.items()
                               if all(previous.qualified(x,name) for x in row)]
    for record in times.values():
        record['first_poll'] = [x for x in record['first_poll'] if x>=0]
    latency = {k:{name:[percentile2(vv,50),percentile2(vv,95)] for name,vv in record.items()}
               for k,record in times.items()}
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),rules=a.c.digest(Path(v.__file__)),
                baseline=previous.LOCK,stats=stats,runs=runs,doubled_median_p95_ns=latency,
                original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
