"""Passive paired replay only. No protected operations, network or phase labels."""
from base64 import b64encode, b64decode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import capture241 as h
from capture241 import a, check, MODES, HERE, encode, digest, verify_or_write
from resume242 import Session, GAP
from phase_request_resume_frame import restart_masks
from phase_request_handler_history import CATALOG, COUNT
from phase_request_two_lines import METHOD

PRIOR = '5d0b43f2e92becac8b471dae69333c61ee4a36bdd90e09176f3693e5aa168004'
SQL = '2c4a82790b324498550b4df24528ee840d531760a8d497100d446d3c2566b42f'
DEST = HERE/'forecasts242.json'
ARMS = ('control', 'union', 'full', 'independent', 'common')
TAGS = ('recent', 'first', 'unbound', 'unsupported', 'boundary', 'missing_kind', 'renewed')


def pins():
    paths = [HERE/name for name in ('PLAN242C.md','observe242.py','resume242.py',
             'capture242.py','capture241.py','observe241.py','forecasts241.json',
             'live201.json','model222.json','guard240.py','observe240.py','observe239.py')]
    paths += [a.LAB/('phase_request_'+suffix+'.py') for suffix in
              ('execution_frame','resume_frame','attempt_history','dispatch_tree')]
    return {p.name:a.c.digest(p) for p in paths}


def project(events, owners, observer, registry, wrong_frame):
    for event in events:
        if event['op']=='issue':
            for c in event['calls']:
                key = c['token']
                frame = registry[owners[key] ^ int(wrong_frame and h.base.applies(
                    int(event['session'][1:]),key))]
                observer.observe(token=key,frame=frame,operand=frame.operand,at=event['at']-1)
            replies = observer.feed(event)
            check(len(replies)==len(observer.categories))
            return encode(replies), bytes(TAGS.index(t) for t in observer.categories)
        check(not observer.feed(event))
    return None


def replay(blocks, owners, model, arm, i, stop=None):
    state = Session(f's{i}',0,model,variant=arm if arm in ARMS[:3] else 'union')
    stream = 'loss' if arm in ARMS[:3] else 'all_wrong'
    registry = {}
    chunks = []
    for pos, block in enumerate(blocks):
        events = block[stream]
        if pos == 0:
            for e in events[:2]:
                check(e['op']=='seat' and not state.feed(e))
            for k in (0,1):
                registry[k] = state.open_frame(slot=f'w{k}',generation=1,operand=object(),at=2)
            events = events[2:]
        out = project(events, owners, state, registry, arm=='common')
        if out is not None:
            chunks.append(out)
            if stop == pos//2:
                check(state.pending and pos%2==0)
                return chunks
    check(stop is None and not state.pending and not state._sample and not state._issued)
    return chunks


def freeze(raw):
    return [digest(raw), len(raw), b64encode(zlib.compress(raw, 9)).decode('ascii')]


def unpack(entry):
    seal, count, text = entry
    data = zlib.decompress(b64decode(text, validate=True))
    check(len(data)==count and digest(data)==seal)
    return data


def sqlite(model):
    # Negative control. Only order, version, previous successful reads and
    # relative times are available. Worker frames here are hypothetical.
    records = json.loads((HERE/'live201.json').read_bytes())['records']
    check(len(records)==128)
    outcomes = []
    for group in records:
        check(len(group)==4)
        one = []
        for j,(key,_,_,run) in enumerate(group):
            one.append((key[2],key[4],run[0][0]))
        v, service, at = one[2]
        check(at-one[1][2]>GAP)
        if one[1][0]!=v:
            outcomes.append(['different',63,63,63])
            continue
        masks = []
        for kind in (CATALOG,0):
            past = tuple((METHOD['GET'],1,s*COUNT+kind) for version,s,t in one[:2]
                         if v==version and t<at)
            check(len(past)==2)
            masks.append(restart_masks(model,past,'GET',service,kind))
        outcomes.append(['same',masks[0][0][0],masks[0][1][0],masks[1][0][0]])
    return outcomes


def forecast(root, *, prefixes):
    pin = pins()
    check(pin['forecasts241.json']==PRIOR and pin['live201.json']==SQL)
    prior = json.loads(h.DEST.read_bytes())['seals']
    m = h.model()
    outputs = {}
    totals = Counter()
    for i,r in enumerate(h.f.m.source(root)):
        owners = h.base.b.schedule(r['clients'])
        for mode in MODES:
            blocks = list(h.streams(r,i,mode))
            n = len(blocks)//2
            check(n*2==len(blocks))
            for arm in ARMS:
                rows = replay(blocks, owners, m, arm, i)
                check(len(rows)==n)
                if prefixes:
                    for cut in (0, n//2, n-1):
                        check(replay(blocks,owners,m,arm,i,cut)==rows[:cut+1])
                cols, tags = (b''.join(v) for v in zip(*rows,strict=True))
                check(len(cols)==4*len(tags))
                outputs[f'{mode}/{arm}/{i}'] = (freeze(cols), freeze(tags))
                totals[mode+'/'+arm] += len(tags)
    for mode in MODES:
        whole = b''.join(unpack(outputs[f'{mode}/control/{i}'][0]) for i in range(12))
        check(prior[mode+'/loss']['rows']==digest(whole))
        for arm in ARMS:
            check(totals[mode+'/'+arm]==6088)
    check(pins()==pin)
    return dict(pins=pin,records=outputs,totals=totals,sqlite=sqlite(m),
                clock='replay',original_assignment=None,delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,forecast(Path(sys.argv[1]),prefixes=True),len(sys.argv)==3))
