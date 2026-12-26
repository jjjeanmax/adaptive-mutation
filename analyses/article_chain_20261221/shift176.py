"""Re-evaluate all 60 pre-existing positions of losses, no timing claims."""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
import sys
import capture176b as source
from capture176b import c, check, digest, save, HERE, Observer, sensor
from paceoffset173 import hidden, WIDTHS, original
from runs176 import passes


NAMES = ('base','both','resilient','repeat')


def pins():
    paths = (Path(__file__),HERE/'PLAN176S.md',HERE/'paceoffset173.py',
             HERE/'offset171.py',HERE/'runs176.py')
    return source.pins() | {v.name:digest(v) for v in paths}


def replay(arg):
    raw,width,offset,previous = arg
    lost = hidden(len(raw),width,offset)
    base = c.recover(previous,4)[0]
    receiver = Observer(*c.setup())
    tape = {}
    for tick,batch in c.r.batches(raw):
        calls = tuple(sensor(receiver.windows,x) if j in lost else x for j,x,_ in batch)
        answers = receiver.begin(tick,calls,complete=True)
        check(receiver.valid)
        for (j,_,_),values in zip(batch,answers,strict=True):
            check(j not in tape and values.base==base[j])
            if j in lost:
                check(values.base==63 and values.resilient in (values.projected,63))
                check(values.projected in (values.enriched,63))
            else:
                check(set(values)=={values.base})
            tape[j] = tuple(values)
        check(receiver.finish(tuple(link for _,_,link in batch)))
    check(len(tape)==len(raw)==len(base))
    return c.model.stored([tape[j] for j in range(len(tape))])


def capture(root):
    manifest = pins()
    earlier = original()
    result = {}
    with ProcessPoolExecutor(max_workers=6) as pool:
        for i,rec in enumerate(c.model.b.m.source(root)):
            raw = c.model.b.m.incoming(rec)
            for width in WIDTHS:
                for offset in range(10*width):
                    tag = f'{i}/{width}/{offset}'
                    result[tag]=pool.submit(replay,(raw,width,offset,earlier.pop(tag)))
        entries = {tag:f.result() for tag,f in result.items()}
    check(not earlier and len(entries)==720 and pins()==manifest)
    return dict(pins=manifest,entries=entries,names=NAMES)


def score(root,pin):
    from score176b import account, paired, reference, matching, chronology
    check(digest(HERE/'shifts176.json')==pin)
    doc = c.read('shifts176')
    check(doc['pins']==pins() and tuple(doc['names'])==NAMES)
    chronology.provenance(root)
    scores,pairs = (defaultdict(lambda:defaultdict(Counter)) for _ in range(2))
    for i,rec in enumerate(c.model.b.m.source(root)):
        ref = reference(rec)
        labels = [r[3] for r in ref]
        matches = list(matching(ref,False))
        for width in WIDTHS:
            counts = Counter()
            for offset in range(10*width):
                tag = f'{width}/{offset}'
                counts.update(hidden(len(labels),width,offset))
                data = c.recover(doc['entries'].pop(f'{i}/{tag}'),len(NAMES))
                for name,seq in zip(NAMES,data,strict=True):
                    key = tag+'/'+name
                    for pred,q,old in zip(seq,labels,data[0],strict=True):
                        account(scores[key],pred,q,old)
                    paired(pairs[key],matches,labels,seq)
            check(len(counts)==len(labels) and set(counts.values())=={width})
    check(not doc['entries'])
    decisions = {}
    for key,rows in scores.items():
        check(rows['all']['total']==6088 and len(rows)==7 and pairs[key]['all']['n']==328)
        checks = {}
        for q,x in rows.items():
            if q!='all':
                checks[q]=passes({q:(x['total'],x['right'],x['excluded'])})
        decisions[key] = dict(phase=checks,pooled=all(checks.values()),
                              safe=rows['all']['introduced']==0 and rows['all']['new_false_quiet']==0)
    return dict(seal=pin,scores=scores,pairs=pairs,checks=decisions,receipt_times=None,
                corporate_validation=None)


if __name__=='__main__':
    root,mode = Path(sys.argv[1]),sys.argv[2]
    if mode=='capture':
        save('shifts176',capture(root),sys.argv[3:])
    else:
        save('shift176',score(root,mode),sys.argv[3:])
