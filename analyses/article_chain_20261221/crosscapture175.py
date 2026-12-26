"""Preserve original and refined passive forecasts, without applying references."""
from collections import defaultdict
from pathlib import Path
import sys
import crossfit175 as fit
from crossfit175 import c,original,check,read,save,HERE,digest
from phase_request_crossing import Forecast,History,Observer,narrow
from phase_request_recovery import Missing

MODEL = 'a3adedcb50d2c8adb66b88b97220e072ead21763b66fdb04ff4fa61bef719e92'
NAMES = Forecast._fields


def pins():
    return fit.pins() | {Path(__file__).name:digest(Path(__file__)),
                         'crossmodel175.json':digest(HERE/'crossmodel175.json')}


def configured():
    check(digest(HERE/'crossmodel175.json')==MODEL)
    cfg = read('crossmodel175')
    check(cfg['pins']==fit.pins() and cfg['base']==fit.PIN)
    return cfg['cutoff']


def stream(groups, lost, cutoff, *, renamed=False):
    obs = Observer(*c.setup(),cutoff,prepared=renamed)
    for t,batch in groups:
        group = c.rename(batch) if renamed else batch
        calls = tuple(Missing(v.query.request,v.query.before) if i in lost else v
                      for i,v,_ in group)
        values = obs.begin(t+1234567 if renamed else t,calls,complete=True)
        check(obs.valid and len(values)==len(calls))
        check(obs.finish(tuple(link for _,_,link in group)))
        yield from (values[::-1] if renamed else values)


def derive(groups, lost, cutoff, base):
    # The 168 archive has already validated these complete link groups.
    # This incremental projection requires no post-issue evidence at intake.
    history = History()
    for tick,batch in groups:
        items = {}
        for j,v,_ in batch:
            item = v._replace(service=None) if j in lost else v
            items[item.query.request] = item
            elapsed = history.gap(item,tick)
            yield narrow(base[j],elapsed,cutoff)
        history.advance(items,tuple(link for _,_,link in batch),tick)


def project(raw,i,earlier,cutoff,*,main=False):
    groups = c.r.batches(raw)
    result = {}
    for case in c.MODES:
        n,*trace = earlier[case]
        lost = {j for j,b in enumerate(c.r.losses(len(raw),case,i)) if b}
        base = c.recover(trace,3)[2]
        check(n==len(lost) and len(base)==len(raw))
        tape = list(derive(groups,lost,cutoff,base))
        if main:
            check(tape==list(stream(groups,lost,cutoff)))
            check(tape==list(stream(groups,lost,cutoff,renamed=True)))
        for j,(b,s,t) in enumerate(tape):
            check(b==base[j] and s in (2,b) and t in (b,s) and b&t==t and t&s==s)
            if j in lost:
                check(b==s==t==63)
        result[case] = [n,*c.model.stored(tape)]
    return result


def capture(folder,root,outside):
    cfg = configured()
    doc,manifest = original.forecasts(),pins()
    entries,extras = {},defaultdict(list)
    for part in ('r08b','test','r06'):
        source = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        for i,rec in enumerate(source):
            if part=='r08b':
                raw,unbound = c.model.b.m.incoming(rec),0
            else:
                raw,_,unbound = c.model.w.p.assigned(rec)
            key = f'{part}/{i}'
            n,prior = doc['entries'].pop(key)
            check(n==unbound)
            entries[key]=[n,project(raw,i,prior,cfg,main=part=='r08b')]
        print(part,i+1,flush=True)
    for part,seq in c.model.controls(outside):
        i = len(extras[part])
        prior = doc['external'][part][i]
        extras[part].append(project(c.model.external(seq),i,prior,cfg))
    check(not doc['entries'] and len(entries)==264 and pins()==manifest)
    check({k:len(v) for k,v in extras.items()}=={k:len(v) for k,v in doc['external'].items()})
    return dict(pins=manifest,parent=fit.PIN,names=NAMES,entries=entries,external=extras)


if __name__=='__main__':
    save('crosssealed175',capture(*map(Path,sys.argv[1:4])),sys.argv[4:])
