"""Verify branch masks, rejoin positions and source fingerprints before timing."""
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
from pathlib import Path
import json
import sys
import sysconfig

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build340
import capture330 as run
from live330t import PIN, cap, check, digest, d
from phase_request_fork_union import ForkUnion

OUT = build340.OUT
LAB = build340.builder.LAB


def setup(folder=OUT):
    directory = folder.resolve(strict=True)
    check(directory.drive.upper() == "G:")
    sys.path.insert(0, str(directory))
    _, wire, binary, original = d.prior.prior.engines()
    import fork340dense as dense
    import fork340fused as fused
    pins = {}
    for kind, mod in (("dense", dense), ("fused", fused)):
        path = directory/("fork340"+kind+sysconfig.get_config_var("EXT_SUFFIX"))
        check(Path(mod.__file__) == path)
        check((directory/("fork340"+kind+".pyx")).read_text("utf8")==build340.variant(kind))
        pins[kind] = sha256(path.read_bytes()).hexdigest()
    tree = json.loads(cap.p.f.MODEL.read_bytes())
    rules = cap.t.format262.table()
    table = json.loads(d.v.h.MODEL.read_bytes())["tables"]["kind"]
    make = lambda:fused.Fused(cap.ing.Ingress(dense.Incremental(tree,rules)),table)
    return wire, original, make, dict(original=binary, fork=pins)


def audit_slot(model):
    check(not model.invalid and not model.stopped and not model.rejected and model.missing==1)


def worker(job):
    index, root = job
    rec = next(rec for i,rec in enumerate(cap.a.ARCH.m.source(root)) if i==index)
    wire, old, factory, pins = setup()
    frozen = json.loads(run.DEST.read_bytes())["runs"]
    locators = d.sources(rec)
    routes = [(e["request_id"],e["target"],d.v.h.subtype(e["path"]))
              for e in rec["events"] if cap.p.direct(e)]
    checked, steps, forks = [], 0, 0
    for m, mode in enumerate(cap.MODES):
        stream = cap.stream(rec,index,mode)
        events = []
        for e in stream:
            q = e[1]
            token,site,typ = routes[len(events)]
            check(q.token==token)
            grant,reply,_ = next(stream)
            events.append((e,typ if q.kind==4 else None,grant,reply,site))
        check(len(events)==len(routes))
        order,first = d.prior.targets([row[:4] for row in events])
        for gap in (sorted(first.values()) if m else [j for j,_ in order]):
            key = f"{index}/{m}/{gap}"
            for lag,(packed,rejoin,branch) in zip(run.LAGS, frozen[key],strict=True):
                model = ForkUnion(factory)
                services = {}
                reference = cap.unpack(packed)
                check(len(reference)==4*len(events))
                for j,(event,kind,grant,reply,site) in enumerate(events):
                    q = event[1]
                    check(services.setdefault(site,len(services))==q.service)
                    replies = rotations = ()
                    if model.opening is not None:
                        replies,rotations = d.snapshot(locators,model.opening[1].token,
                                                       event[0],lag,services)
                    value = model.issue(event,subtype=kind,replies=replies,rotations=rotations)
                    triple = model.shadow.answers if model.branched>=0 else (value,)*3
                    if bytes((value,*triple)) != reference[4*j:4*j+4]:
                        raise ValueError((index,m,gap,lag,j,"mask mismatch"))
                    if j==gap:
                        model.finish(q.token,authorizations=())
                    else:
                        model.finish(q.token,authorizations=grant,ordinary=reply)
                audit_slot(model)
                check((model.rejoined,model.branched)==(rejoin,branch))
                forks += branch >= 0
                steps += len(events)
            checked.append(key)
    print(index,len(checked),steps,forks,flush=True)
    return checked,steps,forks,pins


def verify(root):
    check(digest(run.DEST)==PIN and root.resolve().drive.upper()=="G:")
    cap.audit.provenance(root)
    frozen = json.loads(run.DEST.read_bytes())
    check(frozen["pins"]==run.pins() and frozen["lags"]==list(run.LAGS))
    unseen = frozen["runs"]
    check(len(unseen)==938)
    total = branches = 0
    pins = setup()[-1]
    with ProcessPoolExecutor(max_workers=4) as pool:
        for keys,steps,forks,used in pool.map(worker,[(i,root) for i in cap.FULL]):
            check(used==pins)
            for name in keys:
                unseen.pop(name)
            total += steps
            branches += forks
    check(not unseen and digest(run.DEST)==PIN)
    print(938,len(run.LAGS),total,branches,PIN,pins,flush=True)


if __name__=="__main__":
    verify(Path(sys.argv[1]))
