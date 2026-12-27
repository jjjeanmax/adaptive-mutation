"""Passive diagnostic. Save current estimates before attaching reference intervals."""
from collections import Counter
import json
from pathlib import Path
import sys

import capture242 as old
from capture242 import HERE, MODES, freeze, unpack, check, verify_or_write
from observe239 import job
from phase_request_resume_shift import shift_masks
from phase_request_handler_history import CATALOG, COUNT, HandlerHistory
from phase_request_two_lines import GAP
import fit222 as transfer

LOCK = '5dbc7801174509ef3d300e38899445c42e67c58eb9c892668f2f68aa4b24a09f'
OUT = HERE/'forecasts243.json'
ARMS = ('strict','tolerant','diverse')
PARTS = ('test','r04','r06')


def pins():
    paths = [Path(__file__), HERE/'PLAN243.md', old.DEST, HERE/'resume242.py',
             HERE/'capture242.py', HERE/'capture221.py', HERE/'fit222.py']
    paths.extend(old.a.LAB / ('phase_request_' + v + '.py')
                 for v in ('resume_shift', 'handler_history', 'two_lines'))
    return {p.name:old.a.c.digest(p) for p in paths}


class ShiftSession(old.Session):
    """Emit the three research channels separately, keep control state unchanged."""
    def __init__(self, *args):
        super().__init__(*args, variant='control')

    def _issue(self, row, at):
        out = super()._issue(row, at)
        self.estimates = []
        for tag, call, reply in zip(self.categories, row['calls'], out, strict=True):
            if tag != 'renewed':
                masks = (reply['main'],)*3
            else:
                check(reply['main'] == 63)
                history = self.histories[job(reply)].past
                masks = shift_masks(history, call['method'], call['service'], call['kind'])
            self.estimates.append(bytes(masks))
        return out


def replay(blocks, owners, model, i):
    state = ShiftSession(f's{i}', 0, model)
    registry = {}
    chunks = []
    for pos, block in enumerate(blocks):
        events = block['loss']
        if not pos:
            for e in events[:2]:
                check(e['op']=='seat' and not state.feed(e))
            for k in (0,1):
                registry[k] = state.open_frame(slot=f'w{k}',generation=1,operand=object(),at=2)
            events = events[2:]
        out = old.project(events, owners, state, registry, False)
        if out is not None:
            chunks.append((*out, b''.join(state.estimates)))
    return chunks


def choices(tracker, tick, method, service, kind):
    """Only before the current close. Never select a lane with a future receipt."""
    check(tracker.begin(tick, method, service, kind))
    eligible = 0
    count = 0
    union = [0]*3
    for state, lane, _ in tracker.open[2]:
        track = state[lane]
        check(not track.pending)
        count += 1
        if track.history and tick - track.last > GAP:
            eligible += 1
            masks = shift_masks(track.history, method, service, kind)
        else:
            masks = (63,)*3
        for a,v in enumerate(masks):
            union[a] |= v
    check(count > 0)
    status = 0 if not eligible else 1 if eligible < count else 2
    return bytes((status, *union))


def unbound(events, lost):
    # Input events are already in strict time order. Matching depends exclusively
    # on preceding service observations and matching client returns.
    tracker = HandlerHistory()
    for tick, index, info, status in events:
        if index is None:
            check(tracker.returned(tick, info, status))
        else:
            method, service, kind = info
            absent = next(lost)
            yield choices(tracker, tick, method, service, 0 if absent else kind)
            check(tracker.closed(None if absent else status))


def transfer_rows(folder, part):
    streams = {m:[] for m in MODES}
    for i,rec in enumerate(transfer.a.source(folder,part)):
        events = list(transfer.timed(rec))
        n = sum(index is not None for t,index,data,status in events)
        for mode in MODES:
            loss = tuple(transfer.a.ARCH.m.losses(n,mode.removeprefix('both_'),i))
            seq = list(unbound(events,iter(loss)))
            check(n == len(seq))
            # Truncate the generator at admission, without executing the close.
            if n:
                mid = n//2
                ix = [k for k,e in enumerate(events) if e[1] is not None][mid]
                sample = unbound(events[:ix+1],iter(loss[:mid+1]))
                check(all(next(sample)==x for x in seq[:mid+1]))
            streams[mode].append(b''.join(seq))
    for mode, blobs in streams.items():
        check(sum(map(len, blobs)) == 4*transfer.a.N[part])
    return {m:[freeze(v) for v in blobs] for m,blobs in streams.items()}


def routine():
    rows = json.loads((HERE/'live201.json').read_bytes())['records']
    counts = Counter()
    for group in rows:
        meta = [(key[2],key[4],run[0][0]) for key,_,_,run in group]
        version,service,t = meta[2]
        check(t-meta[1][2]>GAP)
        for kind in (CATALOG,0):
            history = tuple((0,1,s*COUNT+kind) for v,s,a in meta[:2] if v==version and a<t)
            result = shift_masks(history, 'GET', service, kind)
            counts[str((len(history),kind,result))] += 1
    check(sum(counts.values())==256)
    return counts


def forecast(root, folder):
    pin = pins()
    check(pin[old.DEST.name]==LOCK)
    saved = json.loads(old.DEST.read_bytes())
    check(saved['pins']==old.pins())
    model = old.h.model()
    outputs = {}
    cuts = 0
    for i,rec in enumerate(old.h.f.m.source(root)):
        owners = old.h.base.b.schedule(rec['clients'])
        for mode in MODES:
            blocks = list(old.h.streams(rec,i,mode))
            rows = replay(blocks, owners, model, i)
            key = f'{mode}/control/{i}'
            blobs = tuple(map(b''.join,zip(*rows,strict=True)))
            check(blobs[:2]==tuple(map(unpack,saved['records'][key])))
            check(len(blobs[2])==len(blobs[1])*3)
            for k in (0,len(rows)//2,len(rows)-1):
                check(rows[:k+1]==replay(blocks[:2*k+1],owners,model,i))
                cuts += 1
            outputs[key] = freeze(blobs[2])
    check(len(outputs)==24 and cuts==72)
    other = {p:transfer_rows(folder,p) for p in PARTS}
    check(pin==pins())
    return dict(pins=pin, delivery=None, corporate=None, prefixes=cuts,
                r08b=outputs, transfer=other, sqlite=routine())


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,forecast(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
