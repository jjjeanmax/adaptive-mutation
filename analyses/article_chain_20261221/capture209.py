"""Reproduce the complete frozen 206 output before any comparison with references."""
from pathlib import Path
import sys
import stream206 as t
from stream206 import p,v,HERE,check,digest
from phase_request_prepared_stream import PreparedStream


def pins():
    return dict(model=p.pins(),base=t.FROZEN,plan=digest(HERE/'PLAN209.md'),
                capture=digest(Path(__file__)),
                projection=digest(p.LAB/'phase_request_prepared_stream.py'))


def new_feed(models,lost,case):
    obj = p.Feed(models,lost,case)
    obj.stream = PreparedStream(v.m.p.SCOPE,*models)
    return obj


def compare(models,data,lost,case,expected):
    raw,groups,stamps,receipts = data
    feed = new_feed(models,lost,case)
    seq = []
    for at,batch in groups:
        tick = at+10
        instant = stamps[batch[0][0]]
        check(all(stamps[j]==instant for j,_,_ in batch))
        seq.extend(feed.estimate(tick,instant,batch))
        feed.finish(tick,batch,raw,receipts)
    actual = dict(columns=[v.m.p.coded(x) for x in zip(*seq,strict=True)],
                  questions=feed.questions,counts=dict(feed.stream.counts))
    check(actual==expected)
    return dict(n=len(seq),prepared=feed.stream.prepared_calls,groups=len(groups),
                fingerprint=t.sha256(bytes(x for row in seq for x in row)).hexdigest())


def run(root):
    stamp = pins()
    check(digest(HERE/'sealed206.json')==t.FROZEN)
    frozen = p.c.read('sealed206')
    check(frozen['pins']==stamp['model'])
    models = p.build()
    records = {}
    for i,rec in enumerate(v.p.archives.m.source(root)):
        data = p.source(rec)
        for mode in v.MODES:
            lost = tuple(v.p.archives.m.losses(len(data[0]),mode,i))
            for case in p.CASES:
                name = f'{mode}/{i}/{case}'
                records[name] = compare(models,data,lost,case,frozen['jobs'].pop(name))
        print(i+1,flush=True)
    check(len(records)==168 and not frozen['jobs'] and pins()==stamp)
    return dict(pins=stamp,records=records)


if __name__=='__main__':
    t.save('sealed209',run(Path(sys.argv[1])),sys.argv[2:])
