"""Freeze passive pre-return estimates on earlier two-line archives.

The test reader supplies service observations and past client returns only.
No current line, current outcome, scenario, duration or label enters begin().
"""
from collections import Counter
import json
from pathlib import Path
import sys
import tarfile

from capture220 import check, pin, pack, HERE, LAB, verify_or_write
import capture211 as c
from phase_request_two_lines import Joint, ALL, apply

SEAL = HERE/'sealed221.json'
MODEL = HERE/'model221.json'
PARTS = ('test','r04','r06')
MODES = ('clean','single','bursts')
METHODS = ('union','hard','mix')
N = {'test':24669,'r04':27857,'r06':170636,'train':24706,'validation':24736}
ARCH = c.ARCH
REF = ARCH.p.ref
R04 = '971aefe14217a805054d9da91f5bd58f9e1b6677a89292cd5a7c2098ec41fe45'


def source(folder,part):
    if part!='r04':
        return list(ARCH.p.partition(folder,part))
    path = folder/'article2_r04_20261031T181813Z.tar.gz'
    check(pin(path.read_bytes())==R04)
    with tarfile.open(path,'r:gz') as f:
        rows = [json.load(f.extractfile(m)) for m in f
                if m.isfile() and '/runs/' in m.name and m.name.endswith('.json')]
    check(len(rows)==len({r['run_id'] for r in rows})==72)
    return sorted(rows,key=lambda x:x['run_id'])


def timeline(record,flip=0):
    """Opaque equality within each service and each reply line, in strict order."""
    seen = {}
    events = []
    for stamp,num,e in ARCH.p.events(record):
        if e['target']=='peer':
            continue
        service = seen.setdefault(e['target'],len(seen))
        events.append((round(stamp*1e9),num,(e['method'],service),e['status']))
    for reply in record['clients']:
        if reply['time_s']<record['observation_end_s']:
            who = REF.ACTORS.index(reply['actor']) ^ flip
            events.append((round(reply['time_s']*1e9),None,who,reply['status']))
    events.sort(key=lambda t:t[0])
    check(all(u[0]<v[0] for u,v in zip(events,events[1:])))
    return events


def lines(events,run,mode,tracker):
    # A missing server code stays hidden. A client return may only reconcile.
    lost = iter(ARCH.m.losses(sum(t[1] is not None for t in events),mode,run))
    for tick,index,value,status in events:
        if index is None:
            tracker.returned(tick,value,status)
        else:
            options = tracker.begin(tick,*value)
            yield index,options
            tracker.closed(None if next(lost) else status)


def heldout(events,run,mode,model,flip=False):
    pred = Joint(model['phase'],model['owner'])
    stream = pred.tracker
    cut = model['thresholds']
    out = bytearray()
    max_states = 0
    for _,options in lines(events,run,mode,stream):
        a,b,mix,owners = pred.compare(options)
        if flip:
            owners = (owners>>1)|((owners&1)<<1)
        out.extend(apply(x,y) for x,y in zip((a,b,mix),cut,strict=True))
        out.append(owners)
        max_states = max(max_states,len(stream.states))
    return bytes(out),stream.reason,max_states


def pins():
    paths = (Path(__file__),HERE/'PLAN221.md',HERE/'fit221.py',MODEL,HERE/'ownership108.py',
             HERE/'prepare135.py',HERE/'capture220.py',HERE/'capture210.py',
             HERE/'measure138.py',LAB/'phase_request_two_lines.py')
    return {f.name:c.digest(f) for f in paths}


def forecasts(folder,part,model,mirror=True):
    runs = source(folder,part)
    out = {}
    totals = Counter()
    for i,rec in enumerate(runs):
        events = timeline(rec)
        mirrored = timeline(rec,1) if mirror else None
        for mode in MODES:
            raw,reason,states = heldout(events,i,mode,model)
            if mirror:
                check((raw,reason,states)==heldout(mirrored,i,mode,model,True))
            totals[mode] += len(raw)//4
            out[f'{part}/{i}/{mode}'] = (raw,reason,states)
    check(totals==dict.fromkeys(MODES,N[part]))
    return runs,out


def fingerprint(jobs):
    return {k:[pin(raw),len(raw)//4,reason,max_states]
            for k,(raw,reason,max_states) in jobs.items()}


def freeze(folder):
    model = json.loads(MODEL.read_bytes())
    stamp = pins()
    ids,seeds = set(),set()
    fingerprints = {}
    for part in ('train','validation',*PARTS):
        if part in PARTS:
            runs,jobs = forecasts(folder,part,model)
            fingerprints.update(fingerprint(jobs))
        else:
            runs = source(folder,part)
        keys = {r['seed'] for r in runs}
        hashes = {pin(pack(r['events']).encode()) for r in runs}
        check(not seeds&keys and not ids&hashes)
        seeds.update(keys)
        ids.update(hashes)
        print(part,len(keys),len(runs),flush=True)
    check(stamp==pins())
    return dict(pins=stamp,jobs=fingerprints,mirrored=True,
                archives={'r04':R04,**{k:v[1] for k,v in REF.ARCHIVES.items()}})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = freeze(Path(sys.argv[1]))
    print(verify_or_write(SEAL,result,len(sys.argv)==3))
    print(Counter(v[2] for v in result['jobs'].values()))
