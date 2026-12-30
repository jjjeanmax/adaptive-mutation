"""One local, paired registration timing run. Hides all current outcomes."""
from array import array
from base64 import b64encode, b64decode
from hashlib import sha256
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture330 as run
from capture330 import cap, check, digest, d, DenialUnion
from phase_request_deferred_union import DeferredUnion
from live330t import cases, measure, prior, clock_info
import live330u as baseline
import verify340 as v
from phase_request_fork_union import ForkUnion
from live330t import PIN

DEST = v.OUT/'records340.zb64'
ARMS = ('deferred','fork')


class TimedFork(ForkUnion):
    @property
    def fallback(self):
        # The 330T timer reads fallback.missing after both registrations.
        v.audit_slot(self)
        return self


def pins():
    paths = [HERE/name for name in ('build340.py','verify340.py','PLAN340.md',
                                    'score340.py','live340.py','live330u.py')]
    paths += [v.LAB/name for name in ('phase_request_fork_dense.pxi',
              'phase_request_fork_fused.pxi','phase_request_fork_union.py',
              'tests/test_phase_request_fork_union.py')]
    return baseline.pins() | {f.name:digest(f) for f in paths}


def masks(saved,previous,key):
    return (cap.unpack(saved[key][2][0])[::4],)*2


def capture(root):
    check(root.resolve().drive.upper()=="G:" and DEST.resolve().drive.upper()=="G:")
    stamp = pins()
    cap.audit.provenance(root)
    wire,factory,copied,binary = v.setup()
    selected = cases()
    saved = json.loads(run.DEST.read_bytes())['runs']
    previous = json.loads(d.DEST.read_bytes())['runs']
    data = array('I',range(1,1025))
    parts = data[:32],data[32:]
    check(data.itemsize==4 and parts[0]+parts[1]==data)
    frames,index = [],[]
    serial = 0
    for i,rec in enumerate(cap.a.ARCH.m.source(root)):
        if i not in cap.FULL:
            continue
        locators = d.sources(rec)
        routes = [(e['request_id'],e['target'],d.v.h.subtype(e['path']))
                  for e in rec['events'] if cap.p.direct(e)]
        for r in range(49):
            m = (r+13*cap.FULL.index(i))%49
            for side in ((r+i)%2,1-(r+i)%2):
                gap = selected.pop((i,m,side))
                engines = ((DeferredUnion(factory),wire(serial)),
                           (TimedFork(copied),wire(serial)))
                stream = cap.stream(rec,i,cap.MODES[m])
                rows = measure(stream,routes,gap,locators,engines,serial,i+m+side,data,parts)
                targets = masks(saved,previous,f'{i}/{m}/{gap}')
                codes = []
                for group,mask in zip(rows,targets,strict=True):
                    check(bytes(x[11] for x in group)==mask)
                    n,code,frame = prior.frame(group)
                    check(prior.unpack(n,code,frame)==group)
                    codes.append(code)
                    frames.append(frame)
                index.append([i,m,side,gap,n,*codes])
                serial += n
        print(i,serial,flush=True)
    check(not selected and serial==226478 and stamp==pins())
    header = dict(index=index,pins=stamp,binary=binary,clock=clock_info(),ns=1,
                  python=list(sys.version_info[:3]),extra_delay_ms=30,
                  last_clock='ready plus own update duration',delivery=None)
    raw = json.dumps(header,separators=(',',':'),sort_keys=True).encode('ascii')
    return b64encode(zlib.compress(raw+b'\n'+b''.join(frames),9))+b'\n'


def load(pin):
    check(len(pin)==64 and digest(DEST)==pin)
    head,buf = zlib.decompress(b64decode(DEST.read_bytes().strip(),validate=True)).split(b'\n',1)
    meta = json.loads(head)
    check(meta['pins']==pins() and meta['ns']==1 and meta['extra_delay_ms']==30)
    check(meta["binary"] == v.setup()[-1])
    out,selected,start = {},cases(),0
    for i,m,side,gap,n,*codes in meta['index']:
        check(selected.pop((i,m,side))==gap and len(codes)==2)
        for arm,code in zip(ARMS,codes,strict=True):
            end = start+n*prior.ROW.size
            out[i,m,side,arm] = prior.unpack(n,code,buf[start:end])
            start = end
    check(not selected and start==len(buf) and len(out)==784)
    return out


if __name__=='__main__':
    check(sys.argv[2:]==['--collect-once'] and not DEST.exists())
    payload = capture(Path(sys.argv[1]))
    with DEST.open('xb') as f:
        f.write(payload)
    print(sha256(payload).hexdigest(),len(payload))
