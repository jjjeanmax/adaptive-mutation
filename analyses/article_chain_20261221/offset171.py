"""Deterministic loss-offset sensitivity, no resampling of independent cases.

For each run there are ten offsets for one missing request out of ten,
and fifty offsets for a run of five out of fifty. Each request is hidden
at exactly 10 percent of offsets in both schedules. The ordering is the
original archive ordering. These views must not be pooled as extra runs.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture170
import capture171 as c
from capture171t import PIN, forecasts, check, digest, read, save, HERE
from score168 import matching, reference, chronology
from score169 import account, paired, decision

VARIANTS = ('base','carry','visible','chosen')
WIDTHS = (1,5)


def hidden(n,width,offset):
    check(type(width) is int and width in WIDTHS and type(offset) is int and
          0<=offset<10*width and type(n) is int and n>0)
    return {i for i in range(n) if (i-offset)%(10*width)<width}


def compute(groups,size,lost):
    prior = capture170.replay(groups,lost)
    current = c.replay(groups,lost)
    out = []
    check(len(prior)==len(current)==size)
    for i,(before,after) in enumerate(zip(prior,current,strict=True)):
        check(before.base==after.base)
        if i in lost:
            check(after.visible==after.base==63 and after.chosen in (before.chosen,63))
        else:
            check(before.chosen==after.base and after.chosen==after.visible)
        out.append((after.base,before.chosen,after.visible,after.chosen))
    return out


def capture(root):
    forecasts()
    data = {}
    for i,rec in enumerate(c.model.b.m.source(root)):
        raw = c.model.b.m.incoming(rec)
        groups = c.c.r.batches(raw)
        for width in WIDTHS:
            counts = Counter()
            for offset in range(10*width):
                lost = hidden(len(raw),width,offset)
                counts.update(lost)
                data[f'{i}/{width}/{offset}'] = c.model.stored(compute(groups,len(raw),lost))
            check(len(counts)==len(raw) and set(counts.values())=={width})
        print('preserved',i+1,flush=True)
    check(len(data)==720)
    return dict(pins=c.pins()|{'offset171.py':digest(Path(__file__))},parent=PIN,
                variants=VARIANTS,entries=data)


def measure(root, lock):
    check(len(lock)==64 and digest(HERE/'shifts171.json')==lock)
    chronology.provenance(root)
    d = read('shifts171')
    check(d['parent']==PIN and tuple(d['variants'])==VARIANTS
          and d['pins']==c.pins()|{'offset171.py':digest(Path(__file__))})
    scores,pairs = (defaultdict(lambda:defaultdict(Counter)) for _ in range(2))
    changes = defaultdict(Counter)
    lost_counts = Counter()
    for i,rec in enumerate(c.model.b.m.source(root)):
        refs = reference(rec)
        labels = [r[3] for r in refs]
        matches = list(matching(refs,False))
        for width in WIDTHS:
            for offset in range(10*width):
                tag = f'{width}/{offset}/'
                lost = hidden(len(labels),width,offset)
                lost_counts[tag] += len(lost)
                columns = c.recover(d['entries'].pop(f'{i}/'+tag[:-1]),4)
                for name,values in zip(VARIANTS,columns,strict=True):
                    key = tag+name
                    paired(pairs[key],matches,labels,values)
                    for j,(q,v,base) in enumerate(zip(labels,values,columns[0],strict=True)):
                        account(scores[key],v,q,base)
                        if base==v:
                            continue
                        check(base==63 and v.bit_count()==1)
                        if v!=1<<q:
                            kind = 'hidden' if j in lost else 'current'
                            edge = 'edge' if refs[j][5] else 'internal'
                            changes[f'{width}/{name}'][f'{kind}/{edge}/q{q}->q{v.bit_length()-1}'] += 1
    check(not d['entries'])
    bands, outcomes = {},{}
    for width in WIDTHS:
        check(sum(lost_counts[f'{width}/{o}/'] for o in range(10*width))==6088*width)
        for name in VARIANTS[1:]:
            rows = []
            for offset in range(10*width):
                tag = f'{width}/{offset}/'
                key = tag+name
                check(scores[key]['all']['total']==6088 and pairs[key]['all']['n']==328)
                result = decision(scores[tag+'base'],scores[key],pairs[tag+'base'],pairs[key])
                cell = scores[key]
                result['introduced'] = cell['all']['introduced']
                result['correct'] = all(5*cell[f'q{q}']['right']>=4*cell[f'q{q}']['total'] for q in range(6))
                result['exclusion_limit'] = all(20*cell[f'q{q}']['excluded']<=cell[f'q{q}']['total'] for q in range(6))
                result['both'] = result['correct'] and result['exclusion_limit']
                result['joint'] = result['passed'] and result['both']
                outcomes[key] = result
                rows.append(result)
            band = {k:sum(r[k] for r in rows) for k in ('passed','both','joint','correct','exclusion_limit')}
            for k in ('right','q3','pairs','introduced','new_false_quiet'):
                band[k] = [min(r[k] for r in rows),max(r[k] for r in rows)]
            band['error_free_gain'] = sum(r['introduced']==0 and r['right']>0 for r in rows)
            check(sum(r['introduced'] for r in rows)==sum(changes[f'{width}/{name}'].values()))
            bands[f'{width}/{name}'] = band
    return dict(parent=lock,bands=bands,offsets=outcomes,additional_errors=changes,
                missed=lost_counts,corporate_validation=None,timing=None)


if __name__=='__main__':
    root = Path(sys.argv[1])
    if sys.argv[2]=='capture':
        save('shifts171',capture(root),sys.argv[3:])
    else:
        save('offset171',measure(root,sys.argv[2]),sys.argv[3:])
