"""Direct and alternate estimates. No retrospective selection of the better branch."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture281f as study
from capture281f import HERE, a, base, check, control, f, verify_or_write
import score281 as old
from score281 import ARMS, base as labels, summary

LOCK = '971ef5392212fa2fbabda0362d3247ccc9b4bb6bb7f7c68e34e405d89194e0dc'
DEST = HERE/'score281f.json'


def ordinary(rows, prior, *, stress):
    total = defaultdict(Counter)
    details = {}
    for key, entry in rows.items():
        before, other, after = study.unpack(entry,prior[key])
        counts = Counter(n=len(after), changed=sum(x!=y for x,y in zip(after,before,strict=True)),
                         correct=after.count(1), excluded=sum(not v&1 for v in after),
                         direct=before.count(1),direct_excluded=sum(not v&1 for v in before),
                         lost=sum(x==1 and y!=1 for x,y in zip(before,after,strict=True)),
                         ambiguous=sum(v.bit_count()>1 for v in after))
        if stress:
            source, mode, step = key.split('/')
            ref = base.unpack(prior[f'verified_success/{mode}/{step}'])[1]
            counts['changed_reference'] = sum(x!=y for x,y in zip(ref,after,strict=True))
            if source=='common_error':
                check(other==ref)
        counts['passes'] = int(labels.gate([counts]))
        details[key] = counts
        total[key.rsplit('/',1)[0]].update(counts)
    return dict(total=total,cases=details)


def score(root):
    check(a.c.digest(study.DEST)==LOCK)
    doc = json.loads(study.DEST.read_bytes())
    check(doc['pins']==study.pins())
    earlier = json.loads(base.DEST.read_bytes())
    stress = json.loads(study.fault.DEST.read_bytes())['records']
    labels.order.provenance(root)
    groups = {v:defaultdict(lambda:defaultdict(Counter)) for v in labels.VIEWS}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = labels.reference(rec)
        tags = labels.order.ordering(rec)
        pairs,first = labels.groups(refs)
        states = {v:labels.phases(refs,tags,v) for v in groups}
        for mode in base.b.MODES:
            key = f'{i}/{mode}'
            before, other, after = study.unpack(doc['records'].pop(key), earlier['records'].pop(key))
            masks = [(y,x,z,int(x!=z)) for x,y,z in zip(before,other,after,strict=True)]
            for view, phases in states.items():
                rows = summary(phases, masks, first, pairs)
                check(bool(rows['gates'])==(i in f.trial.FULL))
                check(not rows['all']['new_exclusions'] and not rows['all']['added'])
                for k, row in rows.items():
                    groups[view][mode][k].update(row)
    check(not doc['records'] and not earlier['records'])
    totals = {}
    for view, cases in groups.items():
        by_group = defaultdict(lambda:defaultdict(Counter))
        for mode, rows in cases.items():
            check(rows['all']['n']==6088 and rows['first']['n']==93
                  and rows['pairs']['n']==524 and rows['q03']['n']==3)
            block = by_group[mode.partition('/')[0]]
            for k,row in rows.items():
                block[k].update(row)
            for name in ARMS:
                block['all_four'][name] += int(rows['gates'][name]==4)
        totals[view] = by_group
    return dict(pins=dict(forecasts=LOCK,scorer=a.c.digest(Path(__file__)),
                          boundaries=a.c.digest(Path(labels.order.__file__)),
                          criteria=a.c.digest(Path(labels.__file__)),
                          summary=a.c.digest(Path(old.__file__))),
                totals=totals, normal=ordinary(doc['normal'],earlier['control'],stress=False),
                stress=ordinary(doc['stress'],stress,stress=True),
                columns=dict(intact='alternate waiting',original='direct',next='union'),
                by_mode=groups, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)==3))
