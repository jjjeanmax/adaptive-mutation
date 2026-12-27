"""Audit timed replay independently from forecast construction."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import live243f as h
import score237 as g
import score235 as v
import score243 as r
from live243f import HERE, check

LOCK = '67b45ae623e4f559fc55634bd8fd1b0e7048b4a270efdc41083bad311b278681'
OUT = HERE/'score243f.json'


def load():
    check(h.old.a.c.digest(h.OUT)==LOCK)
    data = json.loads(zlib.decompress(b64decode(h.OUT.read_bytes().strip(), validate=True)))
    check(data['pins']==h.pins() and data['verified']==60880)
    check(data['head']==json.loads(json.dumps(h.HEAD)) and
          data['row']==json.loads(json.dumps(h.ROW)))
    check(data['corporate'] is None and data['original_delivery'] is None)
    check(len(data['records'])==576)
    return data


def cell(x, q, limit):
    own = x.hit!=0 and 0<=x.selected<x.used and x.done<g.LIMIT
    strict = own and x.selected<limit
    bit = 1<<q
    return Counter(n=1, correct=int(x.sent_main==bit),
                   excluded=int(not x.sent_main & bit), missed=int(not x.hit),
                   used_excluded=int(not x.main & bit), own=int(own and x.main==bit),
                   strict=int(strict and x.main==bit), shared=int(x.hit==3))


def passes(phases):
    return len(phases)==6 and all(p['n']>0 and 5*p['strict']>=4*p['n']
        and 20*max(p['excluded'],p['used_excluded'])<=p['n'] for p in phases)


def median2(values):
    seq = sorted(values)
    n = len(seq)
    return seq[(n-1)//2]+seq[n//2] if n else None


def account(run, finish, clocks):
    for (header,entries),(barrier,closed) in zip(run[0],finish,strict=True):
        check(type(barrier) is int and type(closed) is int)
        check(max(header[7],max(x[11] for x in entries))<=barrier<=closed)
        clocks['chosen'].append(header[5])
        clocks['published'].append(header[6])
        clocks['close_cost'].append(closed-barrier)
        clocks['closed'].append(closed)


def counts(flat, controls, refs, pairs, heads, first, pause, clocks):
    phases = [Counter() for _ in range(6)]
    stats = defaultdict(Counter)
    ok = []
    for j,((_,row,_,_),ref) in enumerate(zip(flat,refs,strict=True)):
        q = ref[3]
        entry = cell(row,q,min(c[j][1].used for c in controls))
        phases[q].update(entry)
        stats['total'].update(entry)
        if row.hit:
            clocks['received'].append(row.selected)
        ok.append(entry['strict'])
        if j in pause and q==1:
            check(ref[5])
            stats['boundary'].update(entry)
    for _,left,right,_ in pairs:
        stats['pairs'].update(n=1,strict=ok[left]*ok[right])
    for key, groups in [('changes',heads),('following',[(1,t) for t in first])]:
        for q,group in groups:
            check(all(refs[k][3]==q for k in group))
            stats[key].update(n=1, observed=int(bool(group)),
                              strict=int(bool(group) and all(ok[k] for k in group)))
    return dict(phases=phases, stats=stats, passed=passes(phases))


def pooled(runs, clocks):
    check(len(runs)==12 and len(clocks['closed'])==5120)
    full = [i for i,z in enumerate(runs) if all(p['n'] for p in z['phases'])]
    check(full==[4,5,10,11])
    stats = defaultdict(Counter)
    phases = [Counter() for _ in range(6)]
    for run in runs:
        for name,c in run['stats'].items():
            stats[name].update(c)
        for total,c in zip(phases,run['phases'],strict=True):
            total.update(c)
    check(stats['total']['n']==6088 and stats['pairs']['n']==524)
    check(stats['boundary']['n']==17 and stats['following']['n']==14)
    check(stats['changes']['n']==108 and stats['changes']['observed']==90)
    return dict(phases=phases, stats=stats, passed=passes(phases),
                full_passed=sum(runs[i]['passed'] for i in full),
                median2_ns={k:median2(vals) for k,vals in clocks.items()})


def improved(full, single):
    a,b = (x['stats']['total'] for x in (full,single))
    return (single['median2_ns']['chosen']<full['median2_ns']['chosen']
            and b['strict']>=a['strict'] and b['used_excluded']<=a['used_excluded']
            and single['full_passed']>=full['full_passed'])


def audit(root):
    data = load()
    records = data.pop('records')
    r.old.edge.order.provenance(root)
    saved = r.previous.load()
    serial = 0
    runs = defaultdict(list)
    clocks = defaultdict(lambda:defaultdict(list))
    for i,rec in enumerate(h.old.h.f.m.source(root)):
        refs = r.old.reference(rec)
        pairs,_ = r.old.groups(refs)
        for mode in h.MODES:
            _,batches = h.inputs(rec,i,mode)
            groups = [len(t[1]) for t in batches]
            owners = [(who,) for t in batches for who in t[1]]
            raw,tags = map(h.old.unpack,saved['records'][f'{mode}/control/{i}'])
            rows = r.old.decode(raw)
            check(len(tags)==len(rows)==len(refs))
            check(all(x[3]==who+1 for x,(who,) in zip(rows,owners,strict=True)))
            expected = [x[:2] for x in rows]
            pause = {j for j,t in enumerate(tags) if h.old.TAGS[t] in r.PAUSE}
            _,heads,following = r.transition_sets(rec,refs,pause)
            for repeat in range(2):
                for size in (h.SIZES[::-1] if repeat else h.SIZES):
                    prefix = f'{mode}/{size}/{repeat}/'
                    controls = []
                    measured = {}
                    for arm in h.sequence(i,mode,repeat):
                        run,finish = records.pop(f'{i}/{mode}/{repeat}/{size}/{arm}')
                        if arm in ('full','single'):
                            serial,flat = g.grouped(run,repeat,size,groups,owners,expected,serial)
                            measured[arm] = flat
                            times = clocks[prefix+arm]
                        else:
                            serial,flat = v.validate(run,arm.split('/')[1],repeat,size,
                                                     groups,owners,expected,serial)
                            controls.append(flat)
                            times = defaultdict(list)
                        account(run,finish,times)
                    check(len(controls)==4 and len(measured)==2)
                    for arm,flat in measured.items():
                        key = prefix+arm
                        runs[key].append(counts(flat,controls,refs,pairs,heads,following,
                                                pause,clocks[key]))
    check(serial==245760 and not records and len(runs)==16)
    totals = {k:pooled(vs,clocks[k]) for k,vs in runs.items()}
    gains = {k[:-5]:improved(vs,totals[k[:-4]+'single'])
             for k,vs in totals.items() if k.endswith('/full')}
    check(len(gains)==8)
    return dict(program=h.old.a.c.digest(Path(__file__)), records=LOCK, meta=data,
                totals=totals, runs=runs, gains=gains, stable=all(gains.values()))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
