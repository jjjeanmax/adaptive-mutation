"""Counterfactual source records on the previously studied r08b schedule.

No actor, case or phase is visible to the observer. Synthetic timestamps for
two records are only an ordering device. Do not infer availability in r08b.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import sys

import kitcheck239 as old
import live234b as b
from observe239 import model
from observe240 import Session
from review239 import digest, unpack, pack
from verify239 import HERE, MODES, a, f, check, observations, verify_or_write

DEST = HERE/'forecasts240.json'
ARMS = ('hidden','both','loss','disagree','common')
STATES = ('absent','source','late','conflict','ended')


def pins():
    paths = (Path(__file__),HERE/'PLAN240.md',HERE/'observe240.py',HERE/'observe239.py',
             a.LAB/'phase_request_attempt_history.py',HERE/'kitcheck239.py',
             HERE/'live234b.py',HERE/'verify239.json',f.MODEL)
    return {p.name:a.c.digest(p) for p in paths}


def task(k):
    return dict(task=f't{k}', version=1, attempt=f'a{k}')


def applies(i, token):
    # Approximately one fifth, deterministic and blind to outcomes.
    return int.from_bytes(sha256(pack([i,token])).digest(),'big')%5 == 0


def streams(r, i, mode):
    # These opaque task IDs are conditional on the old client schedule.
    # An assignment is never attributed to the actual archived emitter.
    schedule = b.schedule(r['clients'])
    raw, _ = old.project(observations(r),i,mode)
    for line in raw.splitlines():
        row = unpack(line)
        at = row['at'] = row['at']+32
        if row['op']=='issue':
            for item in row['receipts']:
                item['available'] += 32
            if row['change']:
                for key in ('ended','available'):
                    row['change'][key] += 32
            inputs = {arm:[] for arm in ARMS}
            for c in row['calls']:
                c['available'] = at-1
                token = c['token']
                selected = applies(i, token)
                k = schedule[token]
                base = dict(token=token, service=c['service'], method=c['method'],
                            session=row['session'], until=at+250_000_000)
                for arm in ARMS[1:]:
                    wrong = selected and arm in ('disagree','common')
                    first = task(1-k if wrong else k)
                    inputs[arm].append(dict(base, op='bind',at=at-6,issued=at-7,**first))
                    if not (selected and arm=='loss'):
                        second = first if arm=='common' else task(k)
                        inputs[arm].append(dict(base, op='accept',at=at-2,issued=at-3,**second))
            for messages in inputs.values():
                messages.sort(key=lambda x:x['at'])
                messages.append(row)
            yield inputs
        else:
            check(row['op']=='close')
            for result in row['results']:
                result.update(task(schedule[result['token']]))
            yield {arm:[row] for arm in ARMS}


def encode(answers):
    out = bytearray()
    for x in answers:
        owner = x['task']
        code = 0 if owner is None else 1+int(owner[-1])
        check((code==0)==(x['binding']!='source'))
        if code:
            check(all(x[k]==v for k,v in task(code-1).items()))
        out.extend((x['main'],x['fixed'],STATES.index(x['binding']),code))
    return bytes(out)


def replay(i, inputs):
    instance = model()
    readers = {arm:Session(f's{i}',0,instance) for arm in ARMS}
    for block in inputs:
        replies = {}
        for arm, reader in readers.items():
            for e in block[arm]:
                out = reader.feed(e)
                if out:
                    check(arm not in replies)
                    replies[arm] = encode(out)
        if replies:
            check(set(replies)==set(ARMS))
            yield replies
    for arm, s in readers.items():
        check(s.pending is None and not s.assigned and not s.received)
        if arm!='common':
            check(not s.gap and not s.conflicts)


def collect(root):
    columns = {}
    counts = Counter()
    for i,r in enumerate(f.m.source(root)):
        for mode in MODES:
            frames = list(streams(r,i,mode))
            replies = list(replay(i,frames))
            check(len(replies)*2==len(frames))
            for j in (0,len(replies)//4,len(replies)//2,3*len(replies)//4,len(replies)-1):
                # Stop the iterator immediately after the final issue, before
                # consuming its close. No future block is present at the cut.
                shortened = replay(i,frames[:2*j+1])
                check([next(shortened) for _ in range(j+1)] == replies[:j+1])
                shortened.close()
                counts['cuts'] += 1
            for arm in ARMS:
                blob = b''.join(x[arm] for x in replies)
                columns[i,mode,arm] = blob
            counts.update(groups=len(replies), requests=len(blob)//4)
    check(counts==dict(cuts=120, groups=10240, requests=12176))
    return columns,counts


def seal(cols,counts):
    out = {}
    for mode in MODES:
        for arm in ARMS:
            body = b''.join(cols[i,mode,arm] for i in range(12))
            check(len(body)==4*6088)
            pair = bytes(x for j,x in enumerate(body) if j%4<2)
            out[mode+'/'+arm] = dict(rows=digest(body),masks=digest(pair),
                                    claims=body[2::4].count(1), conflict=body[2::4].count(3))
    return dict(pins=pins(), totals=counts, seals=out, clock='replay',
                historical_assignment=None, delivery=None, corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,seal(*collect(Path(sys.argv[1]))),len(sys.argv)==3))
