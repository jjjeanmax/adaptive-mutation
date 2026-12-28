"""Preserve the 276D arithmetic and controls. Substitute the local receiver."""
from base64 import b64encode,b64decode
import json
from pathlib import Path
import sys
import zlib
from unittest.mock import patch

import live276d as old
from live276d import a,HERE,check

DEST=HERE/'records277c.zb64'
LAST='2877c5151ff0c41ae349f2801450dfa2e4db44a490c54e3baf4c95a68a1c124a'


def pins():
    paths=(Path(__file__),Path(old.__file__),old.DEST,HERE/'PLAN277C.md',
           a.LAB/'phase_request_compact_receiver.pyx',a.LAB/'build_phase_compact_receiver.py')
    check(a.c.digest(old.DEST)==LAST)
    return old.pins()|{f.name:a.c.digest(f) for f in paths}


def receiver():
    sys.path.insert(0,str(a.LAB.parents[1]/'.venv'/'local277'))
    import phase_request_compact_receiver as compact
    return compact.Receiver,a.pin(Path(compact.__file__).read_bytes())


def capture(root):
    stamp=pins()
    cls,digest=receiver()
    earlier=json.loads(zlib.decompress(b64decode(old.DEST.read_bytes())))
    check(earlier['clock']==list(old.clock_info()) and earlier['python']==list(sys.version_info[:3]))
    # live276c.run reads Receiver from its own namespace. Preserve its exact
    # loop, clocks, original tree and controls, including telemetry order.
    with patch.object(old.prev,'Receiver',cls):
        doc=old.capture(root)
    check(doc['pins']==old.pins() and stamp==pins())
    check(earlier['clock']==list(doc['clock']))
    check(all(earlier[f]==doc[f] for f in ('binary','python','clock_unit_ns')))
    for name,r in doc['runs'].items():
        for before,after in zip(old.unpack(earlier['runs'].pop(name)),old.unpack(r),strict=True):
            check(before[-3]==after[-3] and after[-1]==0)
    check(not earlier['runs'])
    return doc|dict(pins=stamp,receiver=digest)


if __name__=='__main__':
    check(len(sys.argv)==3 and sys.argv[2]=='--record' and not DEST.exists())
    archive=capture(Path(sys.argv[1]))
    data=json.dumps(archive,sort_keys=True,separators=(',',':')).encode('ascii')
    with DEST.open('xb') as f:
        f.write(b64encode(zlib.compress(data,9))+b'\n')
    print(DEST.stat().st_size,a.c.digest(DEST))
