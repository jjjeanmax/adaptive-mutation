"""One replay of each schedule. Freeze all counterfactual masks before scoring."""
from pathlib import Path
import sys
import predict197 as p
from predict197 import check, digest, HERE, LAB, saved, clock, c, save
from phase_request_isolated import Isolated

PRIOR = '4a3040024c4debb29745beb6d58dca191b6ad8698827bcdd1f6c33172d6b558a'


def pins():
    check(digest(HERE/'sealed197.json') == PRIOR)
    return dict(p.pins(),prior=PRIOR,**{path.name:digest(path) for path in
         (HERE/'PLAN197B.md',Path(__file__),LAB/'phase_request_isolated.py')})


def replay(groups,lost,model):
    owner = Isolated(p.SCOPE, *model, p.LIMITS)
    rows, stamps = [], []
    total = 0
    for at, batch in groups:
        t = at + 10
        fields = tuple(p.Hint(x.query.request, x.query.before, x.query.method, x.service)
                       if lost[j] else x for j, x, _ in batch)
        links = tuple(x for _,_,x in batch)
        start = clock()
        choices = owner.begin(t, fields, complete=True)
        formed = clock()
        replies = {}
        for (_, item, _), v in zip(batch, choices, strict=True):
            if v.question:
                q = v.question
                replies[q.hint.request] = p.Answer(q,item.query.resource in q.members,t+1)
        masks = owner.issue(t+2, replies, trusted=True)
        issued = clock()
        for mask in masks:
            total = (67*total+mask)%2147483647
        consumed = clock()
        check(owner.close(links,t+4))
        end = clock()
        stamps.append([v-start for v in (formed,issued,consumed,end)])
        check(owner.valid)
        for choice, mask in zip(choices,masks,strict=True):
            inverse = mask
            if choice.question:
                check(mask in (choice.yes,choice.no) and choice.yes!=choice.no)
                inverse = choice.no if mask==choice.yes else choice.yes
            check(mask|inverse==choice.fallback)
            rows.append((mask,inverse))
    return dict(columns=[p.coded(col) for col in zip(*rows,strict=True)],
                total=total,times=saved.a.c.p.p.coded(stamps))


def run(root):
    profile = pins()
    expected = c.read('sealed197')
    records = {}
    model = p.models()
    for i,mode,groups,_,lost,_ in p.batches(root):
        key = f'{mode}/{i}'
        record = replay(groups,lost,model)
        check(record['columns'][0]==expected['records'][key+'/absent/trust']['masks'])
        records[key] = record
    check(len(records)==24 and pins()==profile)
    return dict(pins=profile,records=records)


if __name__ == '__main__':
    check(sys.argv[2:]==['--write'] and not (HERE/'sealed197b.json').exists())
    save('sealed197b',run(Path(sys.argv[1])),sys.argv[2:])
