"""Audit only already sealed estimates, including uncertain or unbound outputs."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture242 as c
from capture242 import HERE, MODES, ARMS, TAGS, check, verify_or_write
import compare240 as old
import score201

LOCK = '5dbc7801174509ef3d300e38899445c42e67c58eb9c892668f2f68aa4b24a09f'
OUT = HERE/'score242.json'
PAUSE = frozenset(('renewed','missing_kind','unsupported','boundary'))


def load():
    check(c.a.c.digest(c.DEST)==LOCK)
    saved = json.loads(c.DEST.read_bytes())
    check(saved['pins']==c.pins())
    check(saved['clock']=='replay' and saved['corporate'] is saved['delivery'] is None)
    check(len(saved['records'])==12*len(MODES)*len(ARMS))
    return saved


def observe(values, tag, ref, owner, row, base):
    q = ref[3]
    b = old.cell(base,owner,q)
    e = old.cell(row,owner,q)
    if base[3] and row[3] and base[3]!=row[3]:
        check(row[3]!=owner)
    stats = dict(**e, gained=int(e['linked'] and not b['linked']),
                 lost=int(b['linked'] and not e['linked']),
                 added=int(e['excluded'] and not b['excluded']),
                 removed=int(b['excluded'] and not e['excluded']))
    values[tag].update(stats)
    values['all'].update(stats)
    if tag in PAUSE:
        values['pause'].update(stats)
        values[f'pause/q{q}'].update(stats)


def sql_control(sqlite):
    score201.report()
    counts = defaultdict(Counter)
    for version,m,f,u in sqlite:
        for mode,mask in zip(('union','full','unknown_kind'),(m,f,u),strict=True):
            counts[version+'/'+mode].update(n=1,correct=int(mask==1),
                excluded=int(not mask&1),unknown=int(mask==63),
                ambiguous=int(mask.bit_count()>1))
    check(counts['same/union']['n']==counts['different/union']['n']==64)
    return dict(counts)


def audit(root):
    s = load()
    # Full byte equality before opening any phase reference.
    verify_or_write(c.DEST,c.forecast(root,prefixes=False),False)
    all_rows = defaultdict(list)
    strata = defaultdict(lambda:defaultdict(Counter))
    for i,r in enumerate(old.f.m.source(root)):
        refs = old.reference(r)
        owners = old.b.schedule(r['clients'])
        expected = [1+owners[e['request_id']] for e in r['events'] if old.edge.p.direct(e)]
        heads = [(entry.phase,h['same_strict']) for entry,h,_ in old.edge.cases(r,refs,Counter())]
        pairs,_ = old.groups(refs)
        first = {k for _,index in heads for k in index}
        for mode in MODES:
            previous = old.edge.forecast(old.edge.v.observations(r),i,mode)
            missing = {j for j,x in enumerate(previous) if not x[3]}
            key = [x[1] for x in previous]
            control = None
            for arm in ARMS:
                k = mode+'/'+arm
                blob, labels = map(c.unpack,s['records'].pop(f'{k}/{i}'))
                rows = old.decode(blob)
                tags = tuple(TAGS[x] for x in labels)
                if arm=='control':
                    control = rows
                    prior_tags = tags
                if arm in ('union','full'):
                    check(prior_tags==tags)
                a = all_rows[k]
                a.append(old.compare(blob,refs,expected,heads,pairs,missing,key))
                for j,(row,ref,expect,base,tag) in enumerate(zip(
                        rows,refs,expected,control,tags,strict=True)):
                    if arm in ('union','full'):
                        check(row[2:]==base[2:] and (row==base or
                              tag=='renewed' and base[:2]==(63,63)))
                    observe(strata[k],tag,ref,expect,row,base)
                    if j in first and tag in PAUSE:
                        strata[k]['first_after_change'].update(old.cell(row,expect,ref[3]))
    check(not s['records'])
    summary = {k:old.summarize(r) for k,r in all_rows.items()}
    for k,data in strata.items():
        check(data['all']['n']==summary[k]['total']['n']==6088)
        if k.split('/')[1] in ('control','union','full'):
            check(data['first']['n']==23 and data['pause']['n']==120)
    return dict(forecasts=LOCK, clock=s['clock'],delivery=None,corporate=None,
                program=c.a.c.digest(Path(__file__)),summary=summary,runs=all_rows,
                strata=strata,sqlite=sql_control(s['sqlite']))


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
