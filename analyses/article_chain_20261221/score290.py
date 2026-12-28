"""Paired changes after freezing item-level evidence. Explicitly count adverse changes."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture290 as k
import score289 as prior
from score289 import (HERE, a, b, c, check, combine, labels, m, passed, previous,
                      s, verify_or_write)


LOCK = '61ab640a640706688f86b1c8e8fed202f0c159001ecb2f1e24b948f94e8b8e79'
BASE = 'd20e29b55d32b1ef125197d1ebf38d0f49bb09a6792b3bd45bba31cb543eac5d'
DEST = HERE/'scores290.json'
ARMS = ('denial','registered','joint')


def load():
    check(a.c.digest(k.DEST)==LOCK and a.c.digest(prior.DEST)==BASE)
    check(a.c.digest(k.prior.DEST)==prior.LOCK and a.c.digest(m.m.DEST)==m.LOCK)
    evidence = json.loads(k.DEST.read_bytes())
    check(evidence['pins']==k.pins())
    return (s.load(),json.loads(m.m.DEST.read_bytes()),json.loads(k.prior.DEST.read_bytes()),
            json.loads(prior.DEST.read_bytes()),evidence)


def alternatives(key,doc,polls,ties,evidence):
    raw = c.unpack(doc['records'].pop(key))
    guard = previous.rule(raw,m.m.unpack(polls['flags'].pop(key)))
    flags = m.m.unpack(ties['flags'].pop(key))
    old = bytes(combine(x,y,bool(t)) for x,y,t in zip(raw[0],guard,flags,strict=True))
    potential = k.unpack(evidence['flags'].pop(key))
    joint = bytes(k.resolve(x,y,v) for x,y,v in zip(old,raw[1],potential,strict=True))
    variants = [bytes(y if y==bit else x for x,y in zip(old,joint,strict=True)) for bit in (2,8)]
    return old,(*variants,joint)


def ordinary(frozen):
    out = defaultdict(Counter)
    for name,pairs in frozen['controls'].items():
        case,_,_,loss,shape = name.split('/')
        for x,y in pairs:
            check(x==y or shape=='distinct' and x==63 and y in (2,8))
            for group in ('all',loss):
                row = out[f'{case}/{shape}/{group}']
                s.tally(row,y,x,1)
                row['previous_excluded'] += not x&1
                row['previous_correct'] += x==1
    return out


def statistics(root):
    doc,polls,ties,base,evidence = load()
    controls = ordinary(evidence)
    setup = c.f.model()
    labels.order.provenance(root)
    counts = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(set))
    gates = defaultdict(dict)
    audit = Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        pairs,first = labels.groups(refs)
        tags = labels.order.ordering(rec)
        states = {v:labels.phases(refs,tags,v) for v in labels.VIEWS}
        packets = c.encoded(c.f.t.notes(rec['clients'],0,'both'),'opening')
        for mode in b.MODES:
            key = f'{i}/{mode}'
            old,masks = alternatives(key,doc,polls,ties,evidence)
            if '/' not in mode or mode.endswith('/0'):
                check(old==prior.online(c.base.archive(rec,i,mode),packets,setup))
                stream = lambda:c.base.archive(rec,i,mode)
                copied,_ = c.compare(stream(),packets,'opening',setup)
                proposals = k.intake(stream(),setup[0],k.keys(rec))
                online = bytes(k.resolve(x,y,z) for x,y,z in zip(old,copied,proposals,strict=True))
                check(online==masks[-1])
                audit[mode] += len(old)
            for view in labels.VIEWS:
                for arm,result in zip(ARMS,masks,strict=True):
                    name = f'{view}/{arm}'
                    distinct = changes[name] if '/' in mode else None
                    cells,part = s.evaluate((old,result),states[view],refs,first,pairs,i,distinct)
                    check(not cells['all']['lost'])
                    if i in c.f.trial.FULL:
                        gates[name][key] = [[x['n'],x['correct'],x['excluded']] for x in part]
                    for group in (mode.split('/')[0],'all_192') if '/' in mode else (mode,):
                        for label,row in cells.items():
                            counts[f'{name}/{group}'][label].update(row)
    check(not doc['records'] and not polls['flags'] and not ties['flags'] and not evidence['flags'])
    for name,results in counts.items():
        view,arm,group = name.split('/')
        modes = [x for x in b.MODES if group=='all_192' and '/' in x or x.split('/')[0]==group]
        byrun = gates[view+'/'+arm]
        for mode in modes:
            old = passed(base['runs'][view],mode)
            new = passed(byrun,mode)
            results['gate']['all_four'] += new
            results['gate']['gained'] += new and not old
            results['gate']['lost'] += old and not new
        for label in ('all','first',*(f'q{q}' for q in range(6))):
            row = results[label]
            old = base['counts'][view+'/'+group][label]
            check(row['n']==old['n'] and row['correct']==row['gained']+old['correct']
                  and row['excluded']==old['excluded']+row['new_exclusions'])
    bounds = {name:s.ceiling(rows,[x for x in b.MODES if '/' in x]) for name,rows in gates.items()}
    distinct = {n:{label:len(items) for label,items in row.items()} for n,row in changes.items()}
    paths = (Path(__file__),Path(prior.__file__),prior.DEST,k.DEST)
    return dict(counts=counts, distinct=distinct, runs=gates, bounds=bounds, ordinary=controls,
                checked=audit, prior_monitor_unchanged=evidence['prior_monitor_unchanged'],
                pins={p.name:a.c.digest(p) for p in paths}, corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, statistics(Path(sys.argv[1])), len(sys.argv)>2))
