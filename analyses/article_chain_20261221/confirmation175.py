"""Projection of confirmed evidence on frozen attempts, plus live parity checks."""
from pathlib import Path
from collections import defaultdict
import sys
import crosscapture175 as k
from crosscapture175 import read,digest,HERE,c,check,save,Missing,configured
from phase_request_confirmation import Evidence,Support,Observer,Results
from paceoffset173 import original,hidden,WIDTHS

NAMES = Results._fields
PARENT = 'd2426eeff908a443afbab00dc169a8b0c31e81d6da4d6ef295c7650a574ede47'


def pins():
    paths = (Path(__file__),HERE/'PLAN175C.md',HERE/'paceoffset173.py',
             c.model.LAB/'phase_request_confirmation.py')
    return k.pins() | {v.name:digest(v) for v in paths}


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


def project(groups,base,candidates):
    support = Support()
    out = []
    for _,batch in groups:
        calls = {}
        for j,curr,_ in batch:
            check(j==len(out))
            out.append(support.apply(curr.query.before,base[j],candidates[j]))
            calls[curr.query.request]=Evidence(curr.query,base[j])
        support.commit(calls,tuple(link for _,_,link in batch))
    check(len(out)==len(base)==len(candidates))
    return out


def predict(raw,i,entries,cut,*,main=False):
    groups = c.r.batches(raw)
    result = {}
    for case in c.MODES:
        n,*trace = entries[case]
        lost = {j for j,b in enumerate(c.r.losses(len(raw),case,i)) if b}
        base,_,candidates = c.recover(trace,3)
        check(n==len(lost) and len(base)==len(raw))
        tape = project(groups,base,candidates)
        if main:
            check(tape==list(stream(groups,lost,cut)))
            check(tape==list(stream(groups,lost,cut,renamed=True)))
        result[case] = [n,*c.model.stored(tape)]
    return result


def capture(folder,root,outside):
    cut = configured()
    check(digest(HERE/'crosssealed175.json')==PARENT)
    doc,manifest = read('crosssealed175'),pins()
    check(doc['pins']==k.pins())
    entries,extras,shifts = {},defaultdict(list),{}
    earlier = original()
    for part in ('r08b','test','r06'):
        source = c.model.b.m.source(root) if part=='r08b' else c.model.partition(folder,part)
        for i,rec in enumerate(source):
            if part=='r08b':
                raw,unbound = c.model.b.m.incoming(rec),0
                groups = c.r.batches(raw)
                for width in WIDTHS:
                    for offset in range(10*width):
                        tag = f'{i}/{width}/{offset}'
                        lost = hidden(len(raw),width,offset)
                        base = c.recover(earlier.pop(tag),4)[0]
                        candidates = [r.chosen for r in k.derive(groups,lost,cut,base)]
                        vals = project(groups,base,candidates)
                        check(all(vals[z]==Results() for z in lost))
                        shifts[tag]=c.model.stored(vals)
            else:
                raw,_,unbound = c.model.w.p.assigned(rec)
            key = f'{part}/{i}'
            n,prior = doc['entries'].pop(key)
            check(n==unbound)
            entries[key]=[n,predict(raw,i,prior,cut,main=part=='r08b')]
        print(part,i+1,flush=True)
    for part,seq in c.model.controls(outside):
        i = len(extras[part])
        prior = doc['external'][part][i]
        extras[part].append(predict(c.model.external(seq),i,prior,cut))
    check(not earlier and len(shifts)==720 and not doc['entries'] and len(entries)==264 and pins()==manifest)
    check({k:len(v) for k,v in extras.items()}=={k:len(v) for k,v in doc['external'].items()})
    return dict(pins=manifest,parent=PARENT,names=NAMES,entries=entries,external=extras,shifts=shifts)


if __name__=='__main__':
    save('confirmed175',capture(*map(Path,sys.argv[1:4])),sys.argv[4:])
