"""Reproduce the two input-support switches without looking up evaluation truth."""
import copy
import json
from pathlib import Path
import sys
import score247 as prev
from score247 import c, HERE, a, MODES, digest, check, verify_or_write
import phase_request_routine_domain as domain

OUT = HERE/'forecasts247e.json'


def pins():
    return dict(control=prev.LOCK,plan=digest(HERE/'PLAN247E.md'),script=digest(Path(__file__)),
                domain=digest(Path(domain.__file__)),capture=digest(Path(c.__file__)))


def setup():
    variants,added,estimators = c.fitted()
    base,extra = variants[:2]
    region = domain.Domain(added)
    bound = (base,domain.Scoped(base,extra,region),domain.Scoped(base,extra,region,True))
    left,right = estimators
    legacy = [left]
    for exact in (False,True):
        item = copy.copy(left)
        item.phase = domain.route(left.phase,right.phase,region,exact)
        legacy.append(item)
    return bound,added,legacy


def finalize(raw,old,counts):
    out = []
    for row,earlier in zip(raw,old,strict=True):
        base,box,exact = row[:3]
        orig,full,unseen,early = earlier[:4]
        check(orig==base and box in (orig,full) and exact in (orig,full))
        check(exact==base or box==exact)
        merged = domain.combined(orig,unseen)
        check(merged&orig==orig and merged&unseen==unseen)
        counts[0]+=int(orig&early!=orig)
        counts[1]+=int(early!=merged)
        record = (base,box,exact,merged)
        if len(earlier)==5:
            check(row[3]==earlier[4] and exact==(full if earlier[4] else orig))
            record += (row[3],)
        out.append(record)
    return c.encode(out)


def capture(folder,root):
    control,_ = prev.sealed()
    bound,added,legacy = setup()
    raw,counts = {},{}
    for name in c.NUM:
        corpus = json.loads((HERE/(name+'.json')).read_bytes())
        for i,r in enumerate(corpus['runs']):
            events = [row[:4] for row in r['events']]
            for mode in MODES:
                key = f'{name}/{i}/{mode}'
                vals = c.numeric(events,i,mode,bound,added)
                raw[key] = finalize(vals,c.decode(control.pop(key)),counts.setdefault(name+'/'+mode,[0,0]))
    check(all(k.startswith(('development/','r08b/','r04/','r06/','test/')) for k in control))
    actual = json.loads(c.cap.PATH.read_bytes())['records']
    old = json.loads(c.old.SEAL.read_bytes())['jobs']
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(source):
            if part!='r08b':
                events = list(c.h.timed(rec))
            for mode in MODES:
                k = f'{part}/{i}/{mode}'
                earlier = c.decode(control.pop(k))
                if part=='r08b':
                    rows = c.bound(rec,i,mode,bound,actual[k])
                    raw[k] = finalize(rows,earlier,counts.setdefault(part+'/'+mode,[0,0]))
                else:
                    rows = c.legacy(events,i,mode,legacy,old[k])
                    # Each input is switched before mixing. The blended answer
                    # need not equal either of the two global models.
                    check([r[0] for r in rows]==[x[0] for x in earlier])
                    raw[k] = c.encode([tuple(r)+(before[1],) for r,before in zip(rows,earlier,strict=True)])
        print(part,flush=True)
    check(len(control)==363 and all(k.startswith('development/') for k in control))
    return dict(records=raw,pins=pins(),counts=counts,corporate=None,delivery=None,
                arms=['original','domain','exact','merged'],legacy_last='extended')


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
