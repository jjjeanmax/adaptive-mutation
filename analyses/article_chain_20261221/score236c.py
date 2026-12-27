"""Audit the sealed local measurements, using the strict windows from study 235."""
from base64 import b64decode
from collections import Counter, defaultdict
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import live236c as h
import score235 as v
from live236c import HERE, a, b, s, t, f, u, check, MODES, SIZES, ARMS
from score233 import passed, percentile2, verify_or_write

LOCK = '87ce5d78b2f733ebd6502c1d7b43e5e465c05019e44860fe5e59dbe58714ea47'
DEST = HERE/'score236c.json'


def load():
    check(a.c.digest(h.DEST) == LOCK)
    data = json.loads(zlib.decompress(b64decode(h.DEST.read_bytes().strip(), validate=True)))
    check(data['pins']==h.pins() and tuple(data['head'])==h.HEAD and tuple(data['row'])==h.ROW)
    check(data['original_delivery'] is data['corporate'] is None and len(data['records'])==480)
    return data['records']


def check_barrier(entries, finish, arm):
    # The close ledger of this group must not affect its own publish.
    if arm not in ('early','joint'):
        check(finish is None)
        return []
    delays = []
    for (header, rows), (barrier, closed) in zip(entries,finish,strict=True):
        d = v.Head(*header)
        check(type(barrier) is int and type(closed) is int and d.sent==d.closed)
        check(max(d.released, max(v.Row(*r).done for r in rows)) <= barrier <= closed)
        delays.append(closed-barrier)
    return delays


def qualified(x, name):
    return passed(x['n'], x[name], max(x['excluded'], x['used_excluded']))


def audit(root):
    records, projections, sealed, alternatives = load(), s.load(), u.load(), b.prev.load()
    stats = defaultdict(lambda: defaultdict(Counter))
    runs = defaultdict(list)
    times = defaultdict(lambda: defaultdict(list))
    serial = 0
    for i,rec in enumerate(f.m.source(root)):
        groups = [len(list(g)) for _,g in groupby(f.m.incoming(rec),key=lambda x:x[0])]
        owners = v.timeline(rec)
        refs = t.t.prior.reference(rec)
        pairs, first = t.t.prior.groups(refs)
        for mode in MODES:
            prefix = f'{i}/{mode}'
            options = b.prev.cap.decode(alternatives.pop(prefix))
            alt = {j for j,x in enumerate(options) if x[2]}
            before, joint = h.targets(prefix, projections, sealed)
            offset = (i+MODES.index(mode)) % len(ARMS)
            order = ARMS[offset:]+ARMS[:offset]
            for repeat in range(2):
                for size in (SIZES[::-1] if repeat else SIZES):
                    batch = {}
                    for arm in (order[::-1] if repeat else order):
                        key = f'{mode}/{size}/{repeat}/{arm}'
                        run, finish = records.pop(f'{prefix}/{repeat}/{size}/{arm}')
                        expected = joint if arm=='joint' else before
                        serial, batch[arm] = v.validate(run,arm,repeat,size,groups,owners,
                                                       expected,serial)
                        delays = check_barrier(run[0],finish,arm)
                        if delays:
                            times[key]['after_barrier'].extend(delays)
                            times[key]['cycle_to_close'].extend(x[1] for x in finish)
                    controls = [batch[k] for k in t.CONTROLS]
                    for arm in ARMS[2:]:
                        key = f'{mode}/{size}/{repeat}/{arm}'
                        for cut in ('main','fixed'):
                            runs[key+'/'+cut].append([Counter() for _ in range(6)])
                        v.summarize(batch[arm], controls, refs, pairs, first, alt,
                                    times, stats, runs, key)
    check(not records and not alternatives and serial==204800)
    for k,g in stats.items():
        check([g[x]['n'] for x in ('all','first','pair','disputed','single')]==
              [6088,93,524,2744,4203])
        check(len(runs[k])==12)
        full = {str(i):row for i,row in enumerate(runs[k]) if all(x['n'] for x in row)}
        check(len(full)==4)
        for name in ('correct','timely'):
            g[name+'_phases'] = [q for q in range(6) if qualified(g['q'+str(q)],name)]
            g[name+'_runs'] = [i for i,row in full.items() if all(qualified(x,name) for x in row)]
    latency = {k:{name:[percentile2(vv,50),percentile2(vv,95)] for name,vv in record.items()}
               for k,record in times.items()}
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),rules=a.c.digest(Path(v.__file__)),
                stats=stats,runs=runs,doubled_median_p95_ns=latency,
                original_delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
