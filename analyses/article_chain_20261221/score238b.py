"""Audit two read orders without changing the controls or phase masks."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import live238b as h
import score238 as last
from score238 import validate_stamps, intersection
import score237 as g
import score235 as v
from live238b import HERE, a, b, s, f, u, prev, check, MODES, SIZES, ARMS
from score233 import percentile2, verify_or_write

LOCK = '99d2635e4c6b0505fd69513cceaa5ba196a6396affa187da1e765c0572ff6f15'
DEST = HERE/'score238b.json'
LINKS = ('pipe','signal')


def load():
    check(a.c.digest(h.DEST)==LOCK)
    data = json.loads(zlib.decompress(b64decode(h.DEST.read_bytes().strip(), validate=True)))
    check(data['pins']==h.pins() and tuple(data['head'])==h.HEAD and tuple(data['row'])==h.ROW)
    check(data['original_delivery'] is data['corporate'] is None and len(data['records'])==576)
    return data['records']


def check_early(r,d,prior):
    check(d.arrived <= r.begin <= r.half <= r.ready <= r.used <= r.done)
    if prior is not None:
        check(r.hit==3 and r.probe1==r.probe2==-1 and r.selected==prior<=r.begin)
        return prior
    check(r.hit in (0,1,2) and r.begin<=r.probe1<=r.half)
    if r.hit==1:
        check(r.selected==r.probe1 and r.probe2==-1)
    else:
        check(r.half<=r.probe2<=r.ready)
        check(r.selected==(r.probe2 if r.hit==2 else -1))
    if r.hit:
        check(d.published<=r.selected<=r.used)
        return r.selected
    return None


def early_group(run, repeat, size, groups, owners, expected, serial):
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
            hit = check_early(v.Row(*row),d,hit)
            prior = row[11]
        for j, entry in enumerate(entries):
            r = v.Row(*entry)
            idx = len(flat)
            forecast = expected[idx]
            check(r.owner==owners[idx][0]==r.source and r.length==width)
            check((r.sent_main,r.sent_fixed)==forecast)
            check((r.main,r.fixed)==(forecast if r.hit and r.used<h.LIMIT else h.UNKNOWN))
            totals[j,(r.main,r.fixed)] += r.length
            flat.append((d,r,n,n-1-j if repeat else j))
    check(len(flat)==len(expected)==len(owners))
    check(sorted([j,*pair,value] for (j,pair),value in totals.items())==bins)
    return serial,flat


def previous_controls():
    found = {}
    for key,(run,finish,marks) in last.load().items():
        if key.endswith(('/plain','/split')):
            check(marks is None)
            found[key] = (run,finish)
    return found


def audit(root):
    past = previous_controls()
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
                    batch, stamps = {}, {}
                    segment = f'{prefix}/{repeat}/{size}'
                    old = list(map(min, *(g.old_limits(past,segment+'/'+link,len(refs))
                                          for link in LINKS)))
                    for arm in (order[::-1] if repeat else order):
                        channel,base = arm.split('/')
                        key = f'{mode}/{size}/{repeat}/{base}'
                        run,finish,marks = records.pop(segment+'/'+arm)
                        if base in ('direct','early'):
                            stamps[arm] = validate_stamps(run,marks,True)
                            validate = early_group if base=='early' else g.grouped
                            serial,batch[arm] = validate(run,repeat,size,groups,owners,expected,serial)
                        else:
                            check(marks is None)
                            serial,batch[arm] = v.validate(run,base,repeat,size,groups,owners,
                                                          expected,serial)
                        delays = g.previous.check_barrier(run[0],finish,
                                                          'joint' if arm in stamps else base)
                        if delays:
                            times[key]['after_barrier'].extend(delays)
                            times[key]['cycle_to_close'].extend(x[1] for x in finish)
                    bounds = [batch[link+'/'+kind] for link in LINKS for kind in v.h.CONTROLS]
                    shared = [min(x[j][1].used for x in bounds) for j in range(len(refs))]
                    for link in ('direct','early'):
                        controls = [batch['signal/'+kind] for kind in v.h.CONTROLS]
                        key = f'{mode}/{size}/{repeat}/{link}'
                        rows = batch['signal/'+link]
                        for cut in ('main','fixed'):
                            runs[key+'/'+cut].append([Counter() for _ in range(6)])
                        flags = v.summarize(rows,controls,refs,pairs,first,alt,times,stats,runs,key)
                        intersection(rows,shared,old,refs,pairs,first,flags,stats,runs,key,
                                     stamps['signal/'+link],times)
    check(not records and not alternatives and not past and serial==245760)
    for k,out in stats.items():
        check([out[x]['n'] for x in ('all','first','pair','disputed','single')]==
              [6088,93,524,2744,4203])
        check(len(runs[k])==12)
        leading = out['leading']
        check(leading['n']==917 and leading['ready_shared']==
              leading['chosen_shared']+leading['wait_cross'])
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
                baseline=last.LOCK,stats=stats,runs=runs,doubled_median_p95_ns=latency,
                original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
