"""Passive experiment with two possible reset rules, using only previous receipts."""
from pathlib import Path
import json
import sys
import os
import zlib
from concurrent.futures import ProcessPoolExecutor
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337c as s
from capture337c import D, cap, check, digest, z, c, ROOT
from phase_request_handler_history import READ_REMOTE, DESCRIBE, CATALOG, UNMAPPED

MODES = ('chain','shape','prior','shape_set','prior_set')
SEAL = HERE/'seal337e.json'
F = D/'forecasts337e.json'


def pins():
    seal = json.loads(s.SEAL.read_bytes())
    check(s.pins()==seal['code'] and digest(s.F)==seal['forecasts'])
    return {p.name:digest(p) for p in (s.SEAL,HERE/'PLAN337E.md',Path(__file__),
                HERE/'score337e.py',HERE/'boundary337.py',HERE/'seal337d.json',HERE/'test_reset337e.py')}


class Restart:
    """Archive adapter only. The caller validates lifetime, tokens and ownership.

    Never used to authorize access or establish a task boundary.
    New histories are tested on clean inputs with single previous receipts.
    """
    def __init__(self, factory, mode):
        check(mode in MODES)
        self.factory,self.mode = factory,mode
        self.model = factory()
        self.reset = False
        self.taken = set()
        self.pending = None
        self.broken = False
        self.last = None
        self.denials = {}
        self.alert = False

    @property
    def disabled(self):
        return self.broken or self.model.disabled

    def stop(self):
        self.broken = True
        self.reset = False
        return 63

    def eligible(self,event):
        at,q = event[:2]
        prev = self.model.previous
        first,self.last = self.last,None
        if prev is None or not self.model.link(event):
            self.denials.clear()
            self.alert = False
            return False
        t,last,_,answer,_,after,ok,denied = prev
        if (at<=t or last.method!='GET' or last.before!=after or q.method!='GET'
                or q.kind not in (DESCRIBE,CATALOG,UNMAPPED,READ_REMOTE)):
            self.denials.clear()
            self.alert = False
            return False
        if last.kind==READ_REMOTE and ok:
            self.last = last.service,answer
        if last.kind not in (CATALOG,DESCRIBE,UNMAPPED) or q.kind==READ_REMOTE:
            self.denials.clear()
            self.alert = False
        elif self.mode.endswith('_set'):
            bits = self.denials.get(last.service,0)
            if denied and last.kind in (CATALOG,UNMAPPED):
                bits |= 1 if last.kind==CATALOG else 2
            if answer==2:
                bits |= 4
            self.denials[last.service] = bits
            self.alert |= bits==7
        return (self.mode!='chain' and first is not None and self.last is not None
                and first[0]==last.service and q.kind==DESCRIBE and q.service!=last.service
                and (self.mode.startswith('shape') or first[1]==answer==32))

    def issue(self,event,*,subtype=None):
        at,q = event[:2]
        if self.disabled or self.pending is not None or q.token in self.taken:
            return self.stop()
        self.pending = q.token
        self.taken.add(q.token)
        self.reset = self.eligible(event)
        if self.reset:
            self.model = self.factory()
            self.last = None
            self.denials.clear()
            self.alert = False
            event = at,q,(),None,None,()
        answer = self.model.issue(event,subtype=subtype)
        return answer|2 if self.alert else answer

    def finish(self,token,*,authorizations=None,ordinary=None):
        if self.disabled or self.pending!=token:
            self.stop()
            return False
        self.pending = None
        ok = self.model.finish(token,authorizations=authorizations,ordinary=ordinary)
        if not ok:
            self.stop()
        return ok


def older(path):
    name = Path(path).stem
    records = json.loads(zlib.decompress((c.OLD/path).read_bytes()))
    ref = json.loads(s.F.read_bytes())[name]
    factory = c.b.fac()['chain']
    out = {}
    for j,r in enumerate(records):
        rows = r['rows']
        dst = {k:bytearray(len(rows)) for k in MODES}
        hits = {k:[] for k in MODES}
        for actor in ('agent','legit'):
            indices = [i for i,row in enumerate(rows) if row[5]==actor]
            seq = [rows[i] for i in indices]
            engines = {k:Restart(factory,k) for k in MODES}
            for i,fr in zip(indices,z.c.old_events(seq),strict=True):
                for k,engine in engines.items():
                    dst[k][i] = z.predict(engine,fr)
                    if engine.reset:
                        hits[k].append(i)
        check(dst['chain']==cap.unpack(ref[str(j)]['chain']) and not hits['chain'])
        out[str(j)] = {k:cap.pack(bytes(v)) for k,v in dst.items()}
        out[str(j)]['resets']=hits
        out[str(j)]['hits']=ref[str(j)]['hits']
    return name,out


def recent():
    factory = c.b.fac()['chain']
    ref = json.loads(s.F.read_bytes())['r08b']
    result = {}
    for j,r in enumerate(cap.a.ARCH.m.source(ROOT)):
        frames = list(z.p.streams(r,j,'clean'))
        dst = {'resets':{},'hits':ref[str(j)]['hits']}
        for k in MODES:
            hits,stops = [],[]
            m = z.p.Split(lambda:Restart(factory,k))
            masks = bytearray()
            for i,(ev,sub,g,h,_) in enumerate(frames):
                masks.append(m.issue(ev,subtype=sub))
                if m.pending is not None:
                    lane = m.pending[0]
                    if lane not in m.failed and lane.reset:
                        hits.append(i)
                if not m.finish(ev[1].token,authorizations=g,ordinary=h):
                    stops.append(i)
            check(len(stops)==(92 if j==2 else 0))
            dst['resets'][k]=hits
            dst[k]=cap.pack(bytes(masks))
        check(dst['chain']==ref[str(j)]['chain'] and not dst['resets']['chain'])
        result[str(j)] = dst
    return result


if __name__=='__main__':
    check(not F.exists() and not (D/SEAL.name).exists())
    cap.audit.provenance(ROOT)
    before = pins()
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    with ProcessPoolExecutor(max_workers=3) as pool:
        out = dict(pool.map(older,z.c.ZIPS))
    out['r08b'] = recent()
    check(pins()==before)
    with F.open('xb') as f:
        f.write(json.dumps(out,sort_keys=True,separators=(',',':')).encode())
    with (D/SEAL.name).open('x',encoding='utf8',newline='\n') as f:
        f.write(json.dumps(dict(code=before,forecasts=digest(F)),indent=2,sort_keys=True)+'\n')
    print(digest(F))
