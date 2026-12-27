"""Paired observation of the original and the prepared group implementation."""
import json
from pathlib import Path
import sys
import zlib

import live250 as x
from live250 import HERE,LAB,MODES,SIZES,check,calibration,save,pack,digest

OUT = HERE/'records250b.zb64'
LOCK = HERE/'pins250b.json'
ARMS = ('plain','split','group','prepared')


def pins():
    paths = (Path(__file__),HERE/'PLAN250B.md',LAB/'build_phase_fields.py',
             LAB/'phase_request_prepared_receiver.py',LAB/'tests/test_phase_request_prepared_receiver.py',
             HERE/'records250.sha256',HERE/'score250.py',HERE/'position250.py')
    return dict(base=x.pins(),extra={p.name:digest(p) for p in paths})


def schedule(i,mode,reverse):
    offset = (i+MODES.index(mode))%len(ARMS)
    arms = ARMS[offset:]+ARMS[:offset]
    return tuple(reversed(arms)) if reverse else arms


def capture(root,smoke=False):
    for sub in ('local230','local250','local250b'):
        sys.path.insert(0,str(HERE.parents[1]/'.venv'/sub))
    from phase_request_compact_tree import CompactModel,NATIVE
    from phase_request_group_receiver import GroupReceiver
    from phase_request_prepared_receiver import PreparedReceiver
    stamp = pins()
    check(PreparedReceiver.fast)
    check(NATIVE and GroupReceiver.fast and (smoke or stamp==json.loads(LOCK.read_bytes())))
    info = calibration()
    model = CompactModel(json.loads((HERE/'model222.json').read_bytes()))
    records,counts = {},{}
    for i,rec in enumerate(x.past.u.h.old.h.f.m.source(root)):
        for mode in MODES:
            data = x.past.u.h.inputs(rec,i,mode)
            if smoke:
                data = data[0],data[1][:32]
            for reverse in range(2):
                prefix = f'{i}/{mode}/{reverse}/'
                for size in (reversed(SIZES) if reverse else SIZES):
                    for arm in schedule(i,mode,reverse):
                        key = prefix+str(size)+'/'+arm
                        worker = PreparedReceiver if arm=='prepared' else GroupReceiver
                        method = 'group' if arm=='prepared' else arm
                        records[key],n = x.clocks(data,model,size,reverse,method,worker)
                        if method=='group':
                            counts[key] = n
        print(i,flush=True)
        if smoke and i==1:
            break
    check(stamp==pins() and (smoke or (len(records),len(counts))==(384,192)))
    return dict(pins=stamp,clock=info,python=list(sys.version_info[:3]),optimized=counts,
                zlib=zlib.ZLIB_RUNTIME_VERSION,records=records,original_delivery=None,corporate=None)


if __name__=='__main__':
    args = sys.argv[1:]
    if args==['--pin']:
        with LOCK.open('xb') as f:
            f.write(pack(pins()))
    elif len(args)==2 and args[1]=='--smoke':
        capture(Path(args[0]),True)
    else:
        check(len(args)==2 and args[1]=='--record' and not OUT.exists())
        save(OUT,capture(Path(args[0])))
