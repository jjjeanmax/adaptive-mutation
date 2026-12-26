"""Cross-pause histories. No test phase or current status is used in issue."""
from pathlib import Path
import sys
import score200 as s
import predict200 as p
from predict200 import archives, HERE, c, check, digest, save, fit, PARTS
from phase_request_prior_prefix import View, votes


def pins():
    paths = (Path(__file__),HERE/'PLAN200B.md',p.parent.p.p.p.LAB/'phase_request_prior_prefix.py')
    check(digest(HERE/'sealed200.json')==s.SEAL and digest(HERE/'model200.json')==s.MODEL)
    return dict(parent=p.pins(),prior=s.SEAL,**{x.name:digest(x) for x in paths})


def observations(raw,missing=()):
    track = View()
    for t,batch in c.r.batches(raw):
        fields = tuple(field for _,field,_ in batch)
        inputs = track.begin(t,fields,complete=True)
        for (j,_,_),x in zip(batch,inputs,strict=True):
            yield j,x
        links = tuple(link for _,_,link in batch)
        status = {field.query.request:raw[j][2][1] for j,field,_ in batch
                  if not missing or not missing[j]}
        check(track.close(links,status,verified=True))


def develop(folder):
    samples = {}
    for split,target in (('train',24434),('validation',24428)):
        samples[split] = streams = ([],[],[])
        n = 0
        for run in archives.p.partition(folder,split):
            raw,labels,_ = archives.frozen.c.model.w.p.assigned(run)
            for j,obs in observations(raw):
                n += 1
                keys = (obs.prefix,obs.key(True),obs.key(False))
                for stream,x in zip(streams,keys,strict=True):
                    if x is not None:
                        stream.append((x,labels[j],run['family']))
        check(n==target)
    return [fit(*data) for data in zip(*samples.values(),strict=True)]


def freeze(folder,root,tables):
    stamp = pins()
    doc = c.read('sealed200')
    check(doc['pins']==p.pins())
    prior = doc['records']
    result = {}
    for part in PARTS:
        for i,rec in enumerate(archives.series(folder,root,part)):
            raw = archives.m.incoming(rec) if part=='r08b' else archives.historical_inputs(rec)
            key = f'{part}/{i}'
            old = {j:v for j,_,_,v,*_ in prior.pop(key) if v!=63}
            rows = {}
            for j,x in observations(raw):
                v = votes(tables,x)
                check(v.prefix==old.get(j,63))
                if v.prefix!=v.methods:
                    rows[j] = list(v)
            if part=='r08b':
                for mode in ('single','bursts'):
                    lost = tuple(archives.m.losses(len(raw),mode,i))
                    for j,x in observations(raw,lost):
                        v = votes(tables,x)
                        check(v.prefix in (63,old.get(j,63)))
                        if v.agreed!=v.prefix:
                            check(j in rows and v.agreed==rows[j][2])
                        if j in rows:
                            rows[j].append(v.agreed)
            result[key] = [(j,*r) for j,r in rows.items()]
        print(part,i+1,flush=True)
    check(not prior and len(result)==264 and stamp==pins())
    return dict(pins=stamp,records=result,model=digest(HERE/'model200b.json'))


if __name__ == '__main__':
    folder,root = map(Path,sys.argv[1:3])
    tables = develop(folder)
    save('model200b',dict(rows=[sorted(t.items()) for t in tables]),sys.argv[3:])
    check(c.read('model200b')['rows'][0]==c.read('model200')['rows'][0])
    save('sealed200b',freeze(folder,root,tables),sys.argv[3:])
