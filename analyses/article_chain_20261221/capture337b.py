"""Paired reporting filter. Preserve all prior internal decisions and primary stops."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337 as a
from capture337 import D, cap, check, digest, ROOT, z, c
import phase_request_first_access as rule

SEAL = HERE/'seal337b.json'
F = D/'forecasts337b.json'


def pins():
    seal = json.loads(a.SEAL.read_bytes())
    check(a.pins()==seal['code'] and digest(a.F)==seal['forecasts'])
    mod = Path(rule.__file__)
    return {p.name:digest(p) for p in (mod,mod.parent/'tests'/('test_'+mod.name),
            a.SEAL,HERE/'PLAN337B.md',Path(__file__),HERE/'score337b.py')}


class Guard:
    def __init__(self, base, core):
        self.base,self.core = base,core
        self.extra = rule.FirstAccess()
        self.original = self.issued = None

    @property
    def disabled(self):
        return self.base.disabled

    def issue(self,event,*,subtype=None):
        self.original = self.base.issue(event,subtype=subtype)
        self.issued = self.extra.issue(event,self.original,
                      restored=self.core.initial.reason is not None)
        return self.issued

    def finish(self,token,*,authorizations=None,ordinary=None):
        ok = self.base.finish(token,authorizations=authorizations,ordinary=ordinary)
        if ok:
            self.extra.close(ordinary)
        else:
            self.extra.stop()
        return ok


def runs(frames,loss,fac,multi,prior,expected):
    stream,dropped = a.profile(frames,loss)
    check(dropped==prior['dropped'])
    matched = cap.unpack(prior['matched'][0])
    def create():
        return Guard(*fac())
    m = z.p.Split(create) if multi else create()
    out,stops = bytearray(),[]
    for j,(ev,sub,g,r,_) in enumerate(stream):
        v = m.issue(ev,subtype=sub)
        if multi:
            lane = m.pending[0] if m.pending is not None else None
            check(lane is not None or m.stop_all)
            raw = 63 if m.stop_all or lane in m.failed or lane.disabled else lane.original
        else:
            raw = m.original
        check(raw==matched[j] and v in (raw,raw|5))
        out.append(v)
        if not m.finish(ev[1].token,authorizations=g,ordinary=r):
            stops.append(j)
    check(stops==expected)
    return cap.pack(bytes(out))


if __name__=='__main__':
    check(not F.exists() and not (D/SEAL.name).exists())
    cap.audit.provenance(ROOT)
    before = pins()
    models = a.factories()
    fac = models['matched']
    ref = json.loads(a.F.read_bytes())
    sched,records = {},{}
    total=0
    for key,pair,_ in c.replays():
        lines = [[(*f,None) for f in z.c.old_events(z.inputs(line))] for line in pair]
        total+=c.test_primary([f[:4] for f in lines[1]],{'guard':lambda:(Guard(*fac()),None)})
        for loss in a.LOSS:
            h = key+'/'+loss
            sched[h] = [runs(line,loss,fac,False,ref['schedules'][h][j],[])
                        for j,line in enumerate(lines)]
    check(total==ref['primary'])
    print('schedules',len(sched),total,flush=True)
    for i,rec in enumerate(cap.a.ARCH.m.source(ROOT)):
        frames = list(z.p.streams(rec,i,'clean'))
        _,_,expected = a.predict(frames,models['service'],'service',True)
        for loss in a.MULTI:
            h = f'{i}/{loss}'
            records[h] = runs(frames,loss,fac,True,ref['records'][h],expected)
    check(pins()==before)
    with F.open('xb') as f:
        f.write(json.dumps(dict(schedules=sched,records=records,primary=total),
                           sort_keys=True,separators=(',',':')).encode())
    with (D/SEAL.name).open('x',encoding='utf8',newline='\n') as f:
        f.write(json.dumps(dict(code=before,forecasts=digest(F)),indent=2,sort_keys=True)+'\n')
    print(digest(F))
