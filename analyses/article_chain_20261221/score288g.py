"""Paired, exploratory analysis of a guarded transport variant. See PLAN288G."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score288m as m
from score288m import HERE, a, b, c, check, labels, s, verify_or_write
from phase_guarded_copy import GuardedCopy, combine

DEST = HERE/'scores288g.json'


def online(stream, packets, setup):
    model = GuardedCopy(*setup)
    values = []
    for at,q,marks,notice,change,batch in stream:
        envelopes = tuple(packets[n.token] for n in batch)
        check(tuple(e.row for e in envelopes)==batch)
        values.append(model.begin(at,q,envelopes,notice=notice,change=change))
        result,witness,size,source = next(stream)
        model.close(result,witness,size=size,access_source=source)
        check(not model.broken)
    return bytes(values)


def rule(raw, flags):
    return bytes(combine(x,y,bool(t)) for x,y,t in zip(raw[0],raw[1],flags,strict=True))


def irregular(args, lose):
    stream = m.m.irregular(*args)
    for i,arr in enumerate(stream):
        at,q,marks,notice,change,batch = arr
        yield (at,q,(),notice,change,()) if lose and i==1 else arr
        yield next(stream)


def routine(doc, data, setup):
    out = defaultdict(Counter)
    for name,e in doc['controls'].items():
        flags = m.m.unpack(data['monitors'].pop(name))
        group = name.split('/')[1]
        masks = c.unpack(e)
        values = rule(masks,flags)
        for old,now in zip(masks[0],values,strict=True):
            s.tally(out[group],now,old,1)
            out[group]['q1'] += now == 2
    for key,(expected,flags) in data['irregular'].items():
        args = tuple(map(int,key.split('/')))
        sender = c.Sender('opening')
        packets = {}
        stream = irregular(args,False)
        for *_,batch in stream:
            for n in batch:
                packets[n.token] = sender.send(n)
            next(stream)
        for lose in (0,1):
            original = c.compare(irregular(args,lose),{},'opening',setup,no_history=True)[0]
            copied = c.compare(irregular(args,lose),packets,'opening',setup)[0]
            merged = online(irregular(args,lose),packets,setup)
            check(merged == rule((original,copied),flags))
            if not lose:
                check(list(merged)==expected)
            for q in (0,1):
                for arm,values in zip(('copied','merged'),(copied,merged),strict=True):
                    cell = out[f'irregular/{lose}/{q}/{arm}']
                    for x,y in zip(original,values,strict=True):
                        s.tally(cell,y,x,1<<q)
                        cell['baseline_correct'] += x==1<<q
                        cell['baseline_excluded'] += not x & (1<<q)
    return out


def score(root):
    doc = s.load()
    check(a.c.digest(m.m.DEST)==m.LOCK)
    data = json.loads(m.m.DEST.read_bytes())
    check(data['pins']==m.m.pins())
    setup = c.f.model()
    monitors = routine(doc,data,setup)
    labels.order.provenance(root)
    counts,changes,gates = (defaultdict(lambda:defaultdict(Counter)),
                            defaultdict(lambda:defaultdict(set)),defaultdict(dict))
    audited = Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        packets = c.encoded(c.f.t.notes(rec['clients'],0,'both'),'opening')
        refs = labels.reference(rec)
        pairs,first = labels.groups(refs)
        tags = labels.order.ordering(rec)
        states = {v:labels.phases(refs,tags,v) for v in labels.VIEWS}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            raw = c.unpack(doc['records'].pop(key))
            flags = m.m.unpack(data['flags'].pop(key))
            result = rule(raw,flags)
            if '/' not in mode or mode.endswith('/0'):
                check(online(c.base.archive(rec,i,mode),packets,setup)==result)
                audited[mode] += len(result)
            for view in labels.VIEWS:
                agg = changes[view] if '/' in mode else None
                cells,part = s.evaluate((raw[0],result),states[view],refs,first,pairs,i,agg)
                for q,x,y,t in zip(states[view],raw[0],result,flags,strict=True):
                    if q==0 and x & 1 and not y & 1:
                        check(not t)
                        cells['guard']['outside_q0'] += 1
                if i in c.f.trial.FULL:
                    rows = [[x['n'],x['correct'],x['excluded']] for x in part]
                    gates[view][key] = rows
                for group in (mode.split('/')[0],'all_192') if '/' in mode else (mode,):
                    for label,row in cells.items():
                        counts[view+'/'+group][label].update(row)
    check(not doc['records'] and not data['flags'] and not data['monitors'])
    for name,results in counts.items():
        view,group = name.split('/')
        modes = [k for k in b.MODES if (group=='all_192' and '/' in k) or k.split('/')[0]==group]
        results['gate']['all_four'] = sum(all(5*y>=4*n and 20*z<=n for i in c.f.trial.FULL
                  for n,y,z in gates[view][f'{i}/{mode}']) for mode in modes)
    bounds = {view:s.ceiling(rows,[k for k in b.MODES if '/' in k]) for view,rows in gates.items()}
    distinct = {k:{label:len(items) for label,items in row.items()} for k,row in changes.items()}
    paths = (a.LAB/'phase_guarded_copy.py',Path(__file__),HERE/'PLAN288G.md',
             Path(s.__file__),Path(m.__file__),m.m.DEST,c.DEST)
    return dict(counts=counts, distinct=distinct, routine=monitors, runs=gates, bounds=bounds,
                checked_online=audited, pins={p.name:a.c.digest(p) for p in paths},
                corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)>2))
