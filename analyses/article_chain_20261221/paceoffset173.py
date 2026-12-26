"""Passive pace diagnostic, reusing the 60 sealed 171 offsets without inference.

python -B -E paceoffset173.py ROOT capture --write
python -B -E paceoffset173.py ROOT CAPTURE_SHA256 --write

Without --write each command verifies an existing artifact. No scores or
reference intervals are read during capture. Offsets reuse the same runs.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import offset171 as previous
from offset171 import c, hidden, check, digest, read, save, HERE, WIDTHS

PARENT = '77f4893bb73cf0aa5155ffb2d874620851a560cfbf53fb9beed49625d2a1a921'
PREVIOUS_REPORT = '6293621ccebdfec8f682791658c2fe0cbe3af63d7c1a2bc67169e793d39c9067'
VARIANTS = ('base','missing_only','pace','chosen')
CAPTURE = 'paceshifts173'
REPORT = 'paceoffset173'


def eligible(history,tick):
    """Three consecutive prior calls. Repeated stamps count, never deduplicate."""
    if len(history)!=3 or None in history:
        return False
    a,b,d = history
    gaps = b-a,d-b,tick-d
    return min(gaps)>0 and max(gaps)<2*min(gaps)


def choose(base,visible,chosen,missing,history,tick):
    """The prediction on a reported gap can only narrow an unknown base."""
    if not missing:
        check(visible==chosen)
        return base,base,base,chosen
    check(base==visible==63 and (chosen==63 or chosen.bit_count()==1))
    pace = chosen if chosen!=63 and eligible(history,tick) else base
    return base,chosen,pace,chosen


def close(batch,paths,retired,tick,lost):
    """Finish the closed group, propagating rotations along a single chain.

    Missing fields break continuity. Same-key simultaneous requests all have
    the same stamp. With a rotation, its request must be last for this key.
    Otherwise any ambiguous last member must be visible in every ordering.
    """
    by_key,targets = defaultdict(list),set()
    for i,item,link in batch:
        old = item.query.before
        check(item.query.request==link.request and old not in retired)
        if old!=link.after:
            check(link.after not in targets|retired and link.after not in paths)
            targets.add(link.after)
        by_key[old].append((i,link.after))
    for key in by_key.keys()-targets:
        history = paths.pop(key,())
        while key in by_key:
            jobs = by_key.pop(key)
            changed = [(i,k) for i,k in jobs if k!=key]
            check(len(changed)<=1 and len(jobs)<=2)
            if changed:
                jobs = [(i,k) for i,k in jobs if k==key]+changed
                stamps = tuple(None if i in lost else tick for i,_ in jobs)
            else:
                value = None if any(i in lost for i,_ in jobs) else tick
                stamps = (value,)*len(jobs)
            history = (history+stamps)[-3:]
            if not changed:
                break
            retired.add(key)
            key = changed[0][1]
        paths[key] = history
    check(not by_key)


def project(groups,lost,columns):
    base,_,visible,chosen = columns
    n = len(base)
    check(all(len(col)==n for col in columns) and all(0<=i<n for i in lost))
    outputs = [None]*n
    paths,retired = {},set()
    prev = -1
    for tick,batch in groups:
        check(prev<tick and batch)
        prev = tick
        # The link attached to an intake becomes available only after issuance.
        for i,item,_ in batch:
            check(0<=i<n and outputs[i] is None)
            h = paths.get(item.query.before,())
            outputs[i] = choose(base[i],visible[i],chosen[i],i in lost,h,tick)
        close(batch,paths,retired,tick,lost)
    check(None not in outputs)
    return outputs


def pins():
    return dict(parent=PARENT,variants=list(VARIANTS),code=digest(Path(__file__)),
                offset171=digest(HERE/'offset171.py'))


def original():
    check(digest(HERE/'shifts171.json')==PARENT)
    doc = read('shifts171')
    check(doc['parent']==previous.PIN and tuple(doc['variants'])==previous.VARIANTS and
          doc['pins']==c.pins()|{'offset171.py':digest(HERE/'offset171.py')})
    return doc['entries']


def capture(root):
    archive = original()
    output = {}
    manifest = pins()
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(rec))
        n = sum(len(batch) for _,batch in groups)
        for width in WIDTHS:
            counts = Counter()
            for offset in range(10*width):
                key = f'{i}/{width}/{offset}'
                lost = hidden(n,width,offset)
                counts.update(lost)
                columns = c.recover(archive.pop(key),4)
                check(len(columns[0])==n)
                output[key] = c.model.stored(project(groups,lost,columns))
            check(len(counts)==n and set(counts.values())=={width})
    check(not archive and len(output)==720 and manifest==pins())
    return dict(manifest,entries=output)


def result(prior,cell,prior_pairs,pairs):
    row = previous.decision(prior,cell,prior_pairs,pairs)
    row['introduced'] = cell['all']['introduced']
    row['correct'] = all(5*cell[f'q{q}']['right']>=4*cell[f'q{q}']['total'] for q in range(6))
    row['exclusion_limit'] = all(20*cell[f'q{q}']['excluded']<=cell[f'q{q}']['total'] for q in range(6))
    row['both'] = row['correct'] and row['exclusion_limit']
    row['joint'] = row['passed'] and row['both']
    return row


def band(rows):
    summary = {k:sum(r[k] for r in rows) for k in ('passed','both','joint','correct','exclusion_limit')}
    for k in ('right','q3','pairs','introduced','new_false_quiet'):
        summary[k] = [min(r[k] for r in rows),max(r[k] for r in rows)]
    summary['error_free_gain'] = sum(r['introduced']==0 and r['right']>0 for r in rows)
    return summary


def measure(root,lock):
    check(len(lock)==64 and digest(HERE/(CAPTURE+'.json'))==lock)
    doc = read(CAPTURE)
    entries = doc.pop('entries')
    check(doc==pins() and len(entries)==720)
    check(digest(HERE/'offset171.json')==PREVIOUS_REPORT)
    baseline = read('offset171')
    check(baseline['parent']==PARENT)
    previous.chronology.provenance(root)
    scores,pairs = (defaultdict(lambda:defaultdict(Counter)) for _ in range(2))
    changes = defaultdict(Counter)
    lost_counts = Counter()
    for i,rec in enumerate(c.model.b.m.source(root)):
        refs = previous.reference(rec)
        labels = [r[3] for r in refs]
        matches = list(previous.matching(refs,False))
        for width in WIDTHS:
            for offset in range(10*width):
                tag = f'{width}/{offset}/'
                lost = hidden(len(labels),width,offset)
                lost_counts[tag] += len(lost)
                columns = c.recover(entries.pop(f'{i}/'+tag[:-1]),4)
                for name,values in zip(VARIANTS,columns,strict=True):
                    key = tag+name
                    previous.paired(pairs[key],matches,labels,values)
                    for j,(q,v,base) in enumerate(zip(labels,values,columns[0],strict=True)):
                        previous.account(scores[key],v,q,base)
                        if base==v:
                            continue
                        check(base==63 and v.bit_count()==1)
                        if name in ('pace','missing_only'):
                            check(j in lost and v==columns[3][j])
                        if v!=1<<q:
                            kind = 'hidden' if j in lost else 'current'
                            edge = 'edge' if refs[j][5] else 'internal'
                            changes[f'{width}/{name}'][f'{kind}/{edge}/q{q}->q{v.bit_length()-1}'] += 1
    check(not entries and lost_counts==baseline['missed'])
    bands,outcomes,absolute = {},{},{}
    for width in WIDTHS:
        check(sum(lost_counts[f'{width}/{o}/'] for o in range(10*width))==6088*width)
        for name in VARIANTS:
            rows = []
            for offset in range(10*width):
                tag = f'{width}/{offset}/'
                key = tag+name
                cell = scores[key]
                check(cell['all']['total']==6088 and pairs[key]['all']['n']==328)
                row = result(scores[tag+'base'],cell,pairs[tag+'base'],pairs[key])
                if name=='chosen':
                    check(row==baseline['offsets'][key])
                outcomes[key] = row
                absolute[key] = dict(right=cell['all']['right'],excluded=cell['all']['excluded'],
                                     q3=cell['q3']['right'],pairs=pairs[key]['all']['right'])
                rows.append(row)
            k = f'{width}/{name}'
            check(sum(r['introduced'] for r in rows)==sum(changes[k].values()))
            bands[k] = band(rows)
            if name=='chosen':
                check(bands[k]==baseline['bands'][k] and changes[k]==baseline['additional_errors'][k])
    return dict(parent=lock,source=PARENT,bands=bands,offsets=outcomes,absolute=absolute,
                additional_errors=changes,missed=lost_counts,corporate_validation=None,timing=None)


if __name__=='__main__':
    root = Path(sys.argv[1])
    if sys.argv[2]=='capture':
        save(CAPTURE,capture(root),sys.argv[3:])
    else:
        save(REPORT,measure(root,sys.argv[2]),sys.argv[3:])
