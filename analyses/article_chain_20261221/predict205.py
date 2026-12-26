"""Predictions from 204's fixed masks and previously completed responses.

No phase interval, actor or order label is read. The response kind is a
retrospective projection of a documented handler, not a measured channel.
"""
from pathlib import Path
import sys
import score204c as previous
from score204c import c, p, HERE, check, digest, save, MODES, decode, variant
from predict204c import releases, clock, prev
from phase_request_first_read import FirstRead

LAB = p.LAB
HANDLER = 'a277ee425d6e1244af773d90aefeb490c30e3bb8a8400dd2e18d3514777ad67d'
METHODS = ('base','switch','description','commission','missing_type','inverted_type')
CASES = ('pair','checked','shared','none')


def pins():
    paths = [Path(__file__),HERE/'PLAN205.md',HERE/'score204c.py',LAB/'phase_request_first_read.py',
             LAB/'phase_request_service_history.py']
    check(digest(HERE/'sealed204c.json')==previous.SEAL
          and digest(HERE/'sealed204b.json')==previous.trial.SEAL)
    return dict(parent=previous.trial.pins(),prior=previous.SEAL,handler=HANDLER,
                **{f.name:digest(f) for f in paths})


def choices(base,prior,at):
    normal = prior.alternatives(base,at)
    missing = prior._replace(description=None).alternatives(base,at)[2]
    inv = None if prior.description is None else not prior.description
    changed = prior._replace(description=inv).alternatives(base,at)[2]
    return (*normal,missing,changed)


def replay(groups,raw,codes,base,hidden):
    stream = FirstRead(p.m.p.SCOPE,'consumer')
    out = []
    for t,batch in groups:
        fields = tuple(p.Hint(x.query.request,x.query.before,x.query.method,x.service)
                       if hidden[j] else x for j,x,_ in batch)
        prior = stream.begin(t,fields,complete=True)
        for (j,_,_),e in zip(batch,prior,strict=True):
            check(len(out)==j)
            out.append(choices(base[j],e,t))
        links = tuple(l for _,_,l in batch)
        status = {x.request:codes[x.request] for x in links if x.request in codes}
        kind = {}
        for j,_,link in batch:
            rid = link.request
            if rid in status:
                _,(_,_,(_,obj),method),_ = raw[j]
                kind[rid] = method=='GET' and obj in ('/','/info')
        check(stream.close(links,status,kind,verified=True))
    return out


def freeze(root):
    stamp = pins()
    check(digest(root/'source_snapshot'/'loopback_entity_testbed_r08b.py')==HANDLER)
    prior = c.read('sealed204c')
    old = c.read('sealed204b')
    check(prior['pins']==previous.trial.pins() and old['pins']==prev.pins())
    results = {}
    for i,rec in enumerate(p.archives.m.source(root)):
        raw = p.archives.m.incoming(rec)
        stamps = [clock(x['received_s']) for x in rec['events'] if x['source']=='http'
                  and x['target']!='peer' and x['received_s']<24]
        check(len(stamps)==len(raw))
        groups = c.r.batches(raw)
        receipts = prev.records(rec)
        for mode in MODES:
            lost = tuple(p.archives.m.losses(len(raw),mode,i))
            for case in CASES:
                name = f'{mode}/{i}/{case}'
                if case=='none':
                    saved = old['answers'][name][0]
                    codes = {}
                else:
                    saved,stats = prior['jobs'][name]
                    codes,counts = releases(raw,groups,receipts,stamps,lost,case)
                    check(counts==stats)
                base = variant(decode(saved,len(raw)),2)
                out = replay(groups,raw,codes,base,lost)
                check(all(row[0]==row[3]==row[4] for row in out))
                results[name] = [p.m.p.coded(v) for v in zip(*out,strict=True)]
    check(len(results)==96 and stamp==pins())
    return dict(pins=stamp,methods=METHODS,jobs=results)


if __name__=='__main__':
    save('sealed205',freeze(Path(sys.argv[1])),sys.argv[2:])
