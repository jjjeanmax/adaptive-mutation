"""Cross-check every output column, question count and observation count."""
from pathlib import Path
import sys
import live219 as old
from live219 import t, p, v, digest, check, HERE
from phase_request_distinct import DistinctStream


def pins():
    paths = (Path(__file__),HERE/'PLAN219B.md',p.LAB/'phase_request_distinct.py')
    return dict(parent=old.pins(),**{f.name:digest(f) for f in paths})


def feed(models,lost,case,kind):
    obj = p.Feed(models,lost,case)
    obj.stream = kind(v.m.p.SCOPE,*models)
    return obj


def evaluate(root):
    stamp = pins()
    check(digest(HERE/'sealed206.json')==t.FROZEN)
    frozen = p.c.read('sealed206')
    check(frozen['pins']==p.pins())
    models = p.build()
    records = {}
    for i,rec in enumerate(old.m.ARCH.m.source(root)):
        raw,groups,times,receipts = p.source(rec)
        for mode in v.MODES:
            lost = tuple(old.m.ARCH.m.losses(len(raw),mode,i))
            for case in p.CASES:
                name = f'{mode}/{i}/{case}'
                expected = frozen['jobs'].pop(name)
                counts = {}
                for kind in (old.HintStream,DistinctStream):
                    f = feed(models,lost,case,kind)
                    seq = []
                    for at,batch in groups:
                        tick = at+10
                        seq.extend(f.estimate(tick,times[batch[0][0]],batch))
                        f.finish(tick,batch,raw,receipts)
                        check(f.stream.valid)
                    actual = dict(columns=[v.m.p.coded(x) for x in zip(*seq,strict=True)],
                                  questions=f.questions,counts=dict(f.stream.counts))
                    check(actual==expected)
                    counts[kind.__name__] = dict(visible=f.stream.prepared_calls,
                        hidden=f.stream.prepared_hints,groups=getattr(f.stream,'prepared_batches',0))
                records[name] = counts
        print(i+1,flush=True)
    check(len(records)==168 and not frozen['jobs'] and pins()==stamp)
    return dict(pins=stamp,prior=t.FROZEN,records=records)


if __name__=='__main__':
    t.save('sealed219b',evaluate(Path(sys.argv[1])),sys.argv[2:])
