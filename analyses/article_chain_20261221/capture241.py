"""Conditional masks before joining phase labels. Educational schedule only."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys

import capture240 as base
from capture240 import HERE, MODES, a, f, check, digest, pack, encode, model, verify_or_write
from observe241 import Session

ARMS = ('both','loss','disagree','common','missing','other','all_wrong','partial')
DEST = HERE/'forecasts241.json'


def missing(i,token):
    return sha256(pack([i,token,241])).digest()[0]<16


def streams(r, i, mode):
    # Two pre-registered numerical workers, even in the four single-client runs.
    # Neither their index nor the fault indicator is part of the classifier.
    client = base.b.schedule(r['clients'])
    session = f's{i}'
    seats = [dict(op='seat',session=session,issued=0,at=1,until=10**12,
                  slot=f'w{k}',generation=1,**base.task(k)) for k in (0,1)]
    for j,block in enumerate(base.streams(r,i,mode)):
        group = block['both'][-1]
        if group['op']=='close':
            yield {arm:[group] for arm in ARMS}
            continue
        result = {}
        for arm in ARMS:
            source = dict(missing='loss',other='loss',all_wrong='common',partial='loss').get(arm,arm)
            events = (seats if j==0 else []) + block[source][:-1]
            for call in group['calls']:
                token = call['token']
                fault = base.applies(i,token)
                if fault and (arm=='missing' or (arm=='partial' and missing(i,token))):
                    continue
                actual = client[token]
                observed = 1-actual if fault and arm in ('other','all_wrong') else actual
                signature = {k:call[k] for k in ('token','method','service','before','kind')}
                events.append(dict(op='work',session=session,issued=group['at']-2,
                                   at=group['at']-1,until=group['at']+250_000_000,
                                   slot=f'w{observed}',generation=1,**signature))
            result[arm] = [*events, group]
        yield result


def collect(root):
    columns = {}
    diagnostics = {mode+'/'+arm:Counter() for mode in MODES for arm in ARMS}
    counts = Counter()
    instance = model()
    for i,r in enumerate(f.m.source(root)):
        for mode in MODES:
            frames = list(streams(r,i,mode))
            n = len(frames)//2
            check(n*2==len(frames))
            cuts = (0,n//4,n//2,3*n//4,n-1)
            for arm in ARMS:
                reader = Session(f's{i}',0,instance)
                parts = []
                for j,block in enumerate(frames):
                    for event in block[arm]:
                        out = reader.feed(event)
                        if out:
                            check(j%2==0 and len(parts)==j//2)
                            parts.append(encode(out))
                for k in cuts:
                    prefix = Session(f's{i}',0,instance)
                    shortened = []
                    for block in frames[:2*k+1]:
                        for event in block[arm]:
                            out = prefix.feed(event)
                            if out:
                                shortened.append(encode(out))
                    check(prefix.pending is not None and shortened==parts[:k+1])
                    counts['prefix_arms'] += 1
                check(reader.pending is None and not reader.work and not reader.received
                      and not reader.assigned and len(parts)==n)
                key = mode+'/'+arm
                diagnostics[key].update(reader.diagnostics)
                diagnostics[key].update(gaps=int(reader.gap),conflicts=reader.conflicts)
                columns[i,mode,arm] = b''.join(parts)
            counts.update(groups=n,requests=len(columns[i,mode,'both'])//4,cuts=len(cuts))
    check(counts==dict(cuts=120,prefix_arms=960,groups=10240,requests=12176))
    return columns,counts,diagnostics


def sealed(root):
    cols,counts,diagnostics = collect(root)
    seals = {}
    for mode in MODES:
        for arm in ARMS:
            data = b''.join(cols[i,mode,arm] for i in range(12))
            check(len(data)==4*6088)
            pair = bytes(x for j,x in enumerate(data) if j%4<2)
            seals[mode+'/'+arm] = dict(rows=digest(data),masks=digest(pair),
                                       claims=data[2::4].count(1), conflict=data[2::4].count(3))
    pins = base.pins()
    for p in (Path(__file__),HERE/'observe241.py',HERE/'guard240.py',HERE/'PLAN241.md',
              HERE/'forecasts240c.json'):
        pins[p.name] = a.c.digest(p)
    return cols,dict(seals=seals,pins=pins,diagnostics=diagnostics,counts=counts,clock='replay',
                     assignment='conditional',delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,sealed(Path(sys.argv[1]))[1],len(sys.argv)==3))
