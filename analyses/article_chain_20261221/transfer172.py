"""Run-blocked, offline transfer audit of anonymised service/method histories.

All six labels are allowed at every query.  Profile, family and seed are
used to separate partitions only.  The 12 r08b runs were already studied.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import ident171 as x
from ident171 import s, check, MODES, HERE, digest, advance

DEPTHS = (0, 1, 2, 3, 7, 15, 31, 63)
ALL = 63
VIEWS = tuple(k+str(n) for n in DEPTHS for k in ('m','s') if n or k=='m')


class History(tuple):
    def append(self, item):
        return History((*self[-(max(DEPTHS)-1):], x.visible(item)))


def histories(groups, lost):
    """Emit first. Only afterwards join closed links and append to histories."""
    retired, ids = set(), set()
    paths = {}
    last = -1
    for tick,batch in groups:
        check(tick > last and batch)
        last = tick
        pending,targets = defaultdict(list),set()
        for i,c,link in batch:
            token = x.Token(c.query, None if i in lost else c.service)
            key = token.query.before
            check(key not in retired and token.query.request not in ids)
            ids.add(token.query.request)
            before = paths.get(key, (History(),))
            now = x.visible(token)
            yield i, {view:frozenset(x.code((*h,now)[-1-int(view[1:]):],view[0]=='s')
                                     for h in before) for view in VIEWS}
            pending[key].append((token,link))
        for key,pairs in pending.items():
            check(len(pairs)<=2)
            for item,link in pairs:
                check(item.query.request==link.request)
                if link.after!=key:
                    check(link.after not in targets|retired and link.after not in paths)
                    targets.add(link.after)
        done = set()
        for key in pending.keys()-targets:
            paths_for_key = paths.pop(key,(History(),))
            while key in pending:
                check(key not in done)
                done.add(key)
                state = advance(paths_for_key,tuple(pending[key]))
                check(state is not None)
                target,paths_for_key = state
                if key==target:
                    break
                retired.add(key)
                key = target
            paths[key] = paths_for_key
        check(done==pending.keys())


def partition(records):
    # Leave-one-run is a diagnostic: the paired run may remain in training.
    by_seed,by_profile = defaultdict(list),defaultdict(list)
    for i,record in enumerate(records):
        by_seed[record['seed']].append(i)
        by_profile[record['profile']].append(i)
    for pair in by_seed.values():
        check(len(pair)==2 and len({records[i]['family'] for i in pair})==1)
        check({records[i]['mode'] for i in pair}=={'static','mutated'})
        check(len({records[i]['profile'] for i in pair})==1)
    check(len({r['family'] for r in records})==len(by_seed)==6)
    check(len(by_profile)==2)
    return dict(run=[[i] for i in range(len(records))],family=list(by_seed.values()),
                profile=list(by_profile.values()))


def index(runs):
    """Integer IDs compress equal signatures and carry no target information."""
    ids = {view:{} for view in VIEWS}
    out = []
    for run in runs:
        views = {k:[] for k in VIEWS}
        for j,values in enumerate(run):
            for view,signature in values.items():
                table = ids[view]
                views[view].append(table.setdefault(signature,len(table)))
        check(all(len(rows)==len(run) for rows in views.values()))
        out.append(views)
    return out


def rule(counts):
    """Unique training majority. Unseen and tied cells keep all options."""
    if not counts:
        return ALL
    top = max(counts.values())
    winners = [q for q,n in counts.items() if n==top]
    return (1<<winners[0]) if len(winners)==1 else ALL


def fit(rows,labels,held):
    result = defaultdict(Counter)
    for i,run in enumerate(rows):
        if i not in held:
            for sig,label in zip(run,labels[i],strict=True):
                result[sig][label] += 1
    return dict(result)


def score_folds(rows,labels,folds):
    check(sorted(j for fold in folds for j in fold)==list(range(len(rows))))
    results = []
    for fold in folds:
        train = fit(rows,labels,set(fold))
        # Neither the label nor a filtered q3/q5 candidate set is input.
        pred = {key:rule(counts) for key,counts in train.items()}
        answers = [(pred.get(key,ALL), key not in train) for i in fold for key in rows[i]]
        truth = [q for i in fold for q in labels[i]]
        results.append(counts(answers,truth))
    return results


def counts(answers,truth):
    # Columns: n, correct singleton, excluded, unseen, predicted q3, predicted q5.
    result = [[0]*6 for _ in range(6)]
    for (answer,unseen),q in zip(answers,truth,strict=True):
        cell = result[q]
        cell[0] += 1
        cell[1] += int(answer==1<<q)
        cell[2] += int(not answer&(1<<q))
        cell[3] += int(unseen)
        cell[4] += int(answer==8)
        cell[5] += int(answer==32)
    return result


def total(fold_scores):
    return [[sum(group[q][k] for group in fold_scores)
             for k in range(6)] for q in range(6)]


def inventory(records):
    fields = defaultdict(set)
    for record in records:
        for e in record['events']:
            fields[e['source']].update(e)
        for group in ('public_session_rotations','clients','truth','episodes'):
            for e in record[group]:
                fields[group].update(e)
    check(set(fields)=={'http','auth','flow','public_session_rotations',
                        'clients','truth','episodes'})
    return {k:sorted(v) for k,v in fields.items()}


def build_inputs(record,missing):
    groups = s.r.batches(s.model.b.m.incoming(record))
    rows = dict(histories(groups,missing))
    check(rows==dict(histories([(t,s.c.c.rename(g)) for t,g in groups],missing)))
    short = x.features(groups,missing)
    check(len(rows)==len(short) and
          all(rows[j][k]==v for j,part in short.items() for k,v in part.items()))
    return [rows[i] for i in range(len(rows))]


def audit(root):
    s.chronology.provenance(root)
    records = list(s.model.b.m.source(root))
    folds = partition(records)
    scores,by_fold,limits,loss = {},{},{},{}
    for mode in MODES:
        missing = [{j for j,v in enumerate(s.r.losses(len(s.model.b.m.incoming(r)),mode,i))
                    if v} for i,r in enumerate(records)]
        loss[mode] = sum(map(len,missing))
        observed = index([build_inputs(run,hidden)
                          for run,hidden in zip(records,missing,strict=True)])
        refs = [s.reference(r) for r in records]
        labels = [[row[3] for row in ref] for ref in refs]
        check(sum(map(len,labels))==6088)
        alt = [[row[4] if tag=='before' else row[3] for row,tag in
                zip(ref,s.chronology.ordering(r),strict=True)]
               for ref,r in zip(refs,records,strict=True)]
        for view in VIEWS:
            rows = [run[view] for run in observed]
            # In-sample ceilings serve only as a control after scoring.
            for grouping,split in folds.items():
                label = '/'.join((mode,view,grouping))
                result = score_folds(rows,labels,split)
                scores[label] = total(result)
                if grouping=='family':
                    by_fold[label] = result
                    scores[label+'/ordered'] = total(score_folds(rows,alt,split))
            oracle = fit(rows,labels,set())
            limits[mode+'/'+view] = x.bound(oracle,(3,5))
    return dict(pins={p.name:digest(p) for p in (Path(__file__),HERE/'ident171.py')},
                groups=folds, fields=inventory(records), losses=loss,
                columns=['n','right','excluded','unseen','predicted_q3','predicted_q5'],
                scores=scores, family=by_fold, hindsight_35=limits,
                evaluated_live=False, corporate_validation=None)


if __name__=='__main__':
    s.save('transfer172',audit(Path(sys.argv[1])),sys.argv[2:])
