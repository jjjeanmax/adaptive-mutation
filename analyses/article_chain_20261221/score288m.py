"""Paired specificity cost of adding a possible routine explanation."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture288m as m
import score288 as s
from score288 import HERE, a, b, c, check, labels, verify_or_write

LOCK = '346bf838fe7fa30c84e24b247bd4794a13bd79c203120d1bed122837ba9397ff'
DEST = HERE/'scores288m.json'


def joined(flags, masks):
    return bytes(x | y for x,y in zip(flags,masks,strict=True))


def cost(cell, values, flags, target):
    for before, flag in zip(values,flags,strict=True):
        now = before | flag
        s.tally(cell, now, before, target)
        cell['was_correct'] += before == target
        cell['was_excluded'] += not before & target
        cell['was_q1'] += before == 2
        cell['now_q1'] += now == 2


def score(root):
    doc = s.load()
    observed = json.loads(s.DEST.read_bytes())
    check(observed['forecasts'] == s.LOCK and observed['scorer'] == a.c.digest(Path(s.__file__)))
    check(a.c.digest(m.DEST) == LOCK)
    data = json.loads(m.DEST.read_bytes())
    check(data['pins'] == m.pins())
    extras = defaultdict(Counter)
    for k,(before,flags) in data['irregular'].items():
        check(len(before)==len(flags)==32 and set(flags)<={0,1})
        for q in (0,1):
            cost(extras[f'q{q}'],before,flags,1<<q)
            cost(extras[f'q{q}/masked{ k.split("/")[1] }'],before,flags,1<<q)
    controls = defaultdict(Counter)
    for name,e in doc['controls'].items():
        flags = m.unpack(data['monitors'].pop(name))
        group = name.split('/')[1]
        for arm,values in zip(s.ARMS,c.unpack(e),strict=True):
            cost(controls[group+'/'+arm],values,flags,1)
    check(not data['monitors'])
    labels.order.provenance(root)
    counts = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(lambda:defaultdict(set))
    gates = defaultdict(dict)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        pairs,first = labels.groups(refs)
        tags = labels.order.ordering(rec)
        states = {v:labels.phases(refs,tags,v) for v in labels.VIEWS}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            raw = c.unpack(doc['records'].pop(key))
            flags = m.unpack(data['flags'].pop(key))
            for arm,values in zip(s.ARMS,raw,strict=True):
                out = joined(flags,values)
                group = 'all_192' if '/' in mode else mode
                if group not in ('clean','all_192'):
                    continue
                for view in labels.VIEWS:
                    name = view+'/'+arm+'/'+group
                    cells,part = s.evaluate((values,out),states[view],refs,first,pairs,i,changes[name])
                    check(not cells['all']['new_exclusions'] and not cells['all']['gained'])
                    for label,row in cells.items():
                        counts[name][label].update(row)
                    if i in c.f.trial.FULL:
                        gates[name][key] = [[x['n'],x['correct'],x['excluded']] for x in part]
    check(not data['flags'] and not doc['records'])
    for name,rows in gates.items():
        modes = ['clean'] if name.endswith('clean') else [k for k in b.MODES if '/' in k]
        passed = sum(all(5*y>=4*n and 20*z<=n for i in c.f.trial.FULL
                         for n,y,z in rows[f'{i}/{mode}']) for mode in modes)
        counts[name]['gate']['all_four'] = passed
        before = observed['counts'][name]
        for k in ('all','first',*(f'q{q}' for q in range(6))):
            after = counts[name][k]
            check(after['n']==before[k]['n'])
            check(after['correct']+after['lost']==before[k]['correct'])
            check(after['excluded']<=before[k]['excluded'])
    unique = {k:{label:len(items) for label,items in row.items()} for k,row in changes.items()}
    return dict(counts=counts, distinct=unique, routine=controls, irregular=extras,
                forecasts=LOCK, previous=s.LOCK, scorer=a.c.digest(Path(__file__)),
                delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)>2))
