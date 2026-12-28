"""Paired error recovery on the frozen same-tick flags. Pure replay, no actuation."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture289 as capture
import score288g as previous
from score288g import HERE, a, b, c, check, labels, m, s, verify_or_write, combine
from phase_registration_guard import RegistrationGuard


LOCK = '208307f012146787e2211d502d2b948603009b4c59a22dec00b1a5aaf6f43032'
PRIOR = '7b545dbf88657a286a35ce57fe97e4902eee90ff930e2823d361b279b22c7f8f'
DEST = HERE/'scores289.json'


def online(stream, packets, setup):
    model = RegistrationGuard(*setup)
    values = []
    for at,q,marks,notice,change,batch in stream:
        envelopes = tuple(packets[n.token] for n in batch)
        check(tuple(e.row for e in envelopes)==batch)
        values.append(model.begin(at,q,envelopes,notice=notice,change=change))
        result,witness,size,source = next(stream)
        model.close(result,witness,size=size,access_source=source)
        check(not model.broken)
    return bytes(values)


def passed(rows,mode):
    return all(n>0 and 5*y>=4*n and 20*z<=n for i in c.f.trial.FULL
               for n,y,z in rows[f'{i}/{mode}'])


def score(root):
    doc = s.load()
    check(a.c.digest(capture.DEST)==LOCK and a.c.digest(previous.DEST)==PRIOR)
    check(a.c.digest(m.m.DEST)==m.LOCK)
    prior = json.loads(previous.DEST.read_bytes())
    data = json.loads(m.m.DEST.read_bytes())
    frozen = json.loads(capture.DEST.read_bytes())
    check(data['pins']==m.m.pins() and frozen['pins']==capture.pins())
    check(prior['pins'][Path(previous.__file__).name]==a.c.digest(Path(previous.__file__)))
    setup = c.f.model()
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
            pending = m.m.unpack(frozen['flags'].pop(key))
            base = previous.rule(raw,flags)
            result = bytes(combine(x,y,bool(t)) for x,y,t in zip(raw[0],base,pending,strict=True))
            if '/' not in mode or mode.endswith('/0'):
                check(online(c.base.archive(rec,i,mode),packets,setup)==result)
                audited[mode] += len(result)
            for view in labels.VIEWS:
                agg = changes[view] if '/' in mode else None
                cells,part = s.evaluate((base,result),states[view],refs,first,pairs,i,agg)
                check(not cells['all']['new_exclusions'] and not cells['all']['gained'])
                cells['scope']['pending'] = sum(pending)
                for j,(q,x,y,z) in enumerate(zip(states[view],raw[0],base,result,strict=True)):
                    if y==z and not (q==0 and x&1 and not y&1):
                        continue
                    source = refs[j][2]
                    if q==0 and x&1 and not y&1:
                        for name in ('remaining' if not z&1 else 'restored', 'baseline'):
                            label = name+'_'+source
                            cells['routine'][label] += 1
                            if agg is not None:
                                agg[label].add((i,j))
                    if y!=z:
                        check(pending[j] and (y&z)==y and z.bit_count()>1)
                        label = 'q'+str(q)+'_'+source
                        cells['changed'][label] += 1
                        if agg is not None:
                            agg[label].add((i,j))
                if i in c.f.trial.FULL:
                    rows = [[x['n'],x['correct'],x['excluded']] for x in part]
                    gates[view][key] = rows
                    for row,old,x in zip(rows,prior['runs'][view][key],part,strict=True):
                        check(row[0]==old[0] and row[1]+x['lost']==old[1] and row[2]<=old[2])
                for group in (mode.split('/')[0],'all_192') if '/' in mode else (mode,):
                    for label,row in cells.items():
                        counts[view+'/'+group][label].update(row)
    check(not doc['records'] and not data['flags'] and not frozen['flags'])
    for name,results in counts.items():
        view,group = name.split('/')
        modes = [k for k in b.MODES if (group=='all_192' and '/' in k) or k.split('/')[0]==group]
        for mode in modes:
            old = passed(prior['runs'][view],mode)
            new = passed(gates[view],mode)
            results['gate']['all_four'] += new
            results['gate']['gained'] += new and not old
            results['gate']['lost'] += old and not new
        for label in ('all','first',*(f'q{q}' for q in range(6))):
            row = results[label]
            old = prior['counts'][name][label]
            check(row['n']==old['n'] and row['correct']+row['lost']==old['correct']
                  and row['excluded']<=old['excluded'])
    bounds = {view:s.ceiling(rows,[k for k in b.MODES if '/' in k]) for view,rows in gates.items()}
    distinct = {k:{label:len(items) for label,items in row.items()} for k,row in changes.items()}
    paths = (Path(__file__),Path(previous.__file__),previous.DEST,capture.DEST)
    return dict(counts=counts, distinct=distinct, runs=gates, bounds=bounds,
                checked_online=audited, controls_unaffected=frozen['controls_unaffected'],
                pins={p.name:a.c.digest(p) for p in paths}, corporate=None,delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)>2))
