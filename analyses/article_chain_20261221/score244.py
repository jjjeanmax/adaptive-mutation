"""Audit 244 using the frozen 243 delivery contract, including all controls."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live244 as h
import score237 as g
import score235 as v
import score243 as r
from score243f import account, pooled, counts, cell
from live244 import HERE, check

LOCK = 'dfb4e2a0d5204dead632bfca090787e46709f913f5d6c7dfb4b56713289e5c70'
OUT = HERE/'score244.json'


def load():
    check(h.old.a.c.digest(h.OUT)==LOCK)
    data = json.loads(zlib.decompress(b64decode(h.OUT.read_bytes().strip(), validate=True)))
    check(data['pins']==h.pins() and len(data['verified'])==72)
    check(sum(v[0] for v in data['verified'].values())==36528)
    check(data['head']==json.loads(json.dumps(h.HEAD)) and
          data['row']==json.loads(json.dumps(h.ROW)))
    check(data['corporate'] is None and data['original_delivery'] is None)
    check(len(data['records'])==576)
    return data


def archive_clock(refs, pairs, rows, out):
    for q,left,right,_ in pairs:
        room = sum(refs[j][0]<refs[j][1] for j in (left,right))
        correct = rows[left][0]==1 and rows[right][0]==1<<q
        out['all'].update(n=1, correct=int(correct), both=int(room==2),
                          one=int(room==1), neither=int(room==0),
                          matched_with_room=int(room==2 and correct))
        out['q'+str(q)].update(n=1,correct=int(correct),both=int(room==2))


def compare(entries,controls,refs):
    c = Counter()
    for j,ref in enumerate(refs):
        limit = min(row[j][1].used for row in controls)
        a,b = [entries[k][j][1] for k in ('single','direct')]
        check((a.sent_main,a.sent_fixed,a.owner,a.source)==
              (b.sent_main,b.sent_fixed,b.owner,b.source))
        left,right = [cell(x,ref[3],limit) for x in (a,b)]
        c.update(n=1, recovered=int(left['strict']<right['strict']),
                 lost=int(left['strict']>right['strict']),
                 new_exclusion=int(left['used_excluded']<right['used_excluded']),
                 removed_exclusion=int(left['used_excluded']>right['used_excluded']))
    return c


def audit(root):
    data = load()
    records = data.pop('records')
    r.old.edge.order.provenance(root)
    saved = r.previous.load()
    serial = 0
    delta = defaultdict(Counter)
    paired = defaultdict(lambda:defaultdict(Counter))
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
            stamp = sha256(bytes(b for row in rows for b in (row[0],row[1],row[3]))).hexdigest()
            check(data['verified'][f'{mode}/control/{i}']==[len(rows),0,stamp])
            archive_clock(refs,pairs,rows,paired[mode])
            check(all(group[-1]['at']==close['at'] for group,_,close in batches))
            pause = {j for j,t in enumerate(tags) if h.old.TAGS[t] in r.PAUSE}
            _,heads,following = r.transition_sets(rec,refs,pause)
            for repeat in range(2):
                for size in (h.SIZES[::-1] if repeat else h.SIZES):
                    prefix = f'{mode}/{size}/{repeat}/'
                    controls = []
                    measured = {}
                    for arm in h.sequence(i,mode,repeat):
                        run,finish = records.pop(f'{i}/{mode}/{repeat}/{size}/{arm}')
                        if arm in ('single','direct'):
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
                    delta[prefix[:-1]].update(compare(measured,controls,refs))
                    for arm,flat in measured.items():
                        key = prefix+arm
                        runs[key].append(counts(flat,controls,refs,pairs,heads,following,
                                                pause,clocks[key]))
    check(serial==245760 and not records and len(runs)==16)
    totals = {k:pooled(vs,clocks[k]) for k,vs in runs.items()}
    check(len(delta)==8)
    for k,out in delta.items():
        before,after = (totals[k+'/'+arm] for arm in ('single','direct'))
        a,b = (x['stats']['total'] for x in (before,after))
        check(out['n']==6088 and out['recovered']-out['lost']==b['strict']-a['strict'])
        check(out['new_exclusion']-out['removed_exclusion']==b['used_excluded']-a['used_excluded'])
        out['gain'] = int(b['strict']>a['strict'] and after['full_passed']>=before['full_passed'])
    gains = {str(size):sum(c['gain'] for k,c in delta.items()
                           if k.split('/')[1]==str(size)) for size in h.SIZES}
    return dict(program=h.old.a.c.digest(Path(__file__)), records=LOCK, meta=data,
                totals=totals, runs=runs, paired=paired, delta=delta, gains=gains)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(r.verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
