"""Post hoc review of sensitivity to missing events and the initial state."""
import sys
import json
from pathlib import Path
from collections import Counter

from score188 import score, METHODS
from predict188 import HERE, check, frozen, tasks, Record, infer, predict
from phase_review_prefix import Prefix, confirmed


def variants(edition,log,trigger,at):
    def delayed(delay):
        stream = tuple(Record(edition,t,t+delay,k) for t,k in log if t+delay<at)
        cert = Prefix(edition,at-delay-1,at-1,sum(t<=at-delay-1 for t,_ in log))
        return confirmed(edition,trigger,at,stream,cert)
    evidence = tuple(Record(edition,t,t,k) for t,k in log if t<at)
    cert = Prefix(edition,at-1,at-1,sum(t<at for t,_ in log))
    certified = confirmed(edition,trigger,at,evidence,cert,require_vote=True)
    full = delayed(0)
    late = delayed(60)
    # Negative control: silent omission of every repeat. Never present this
    # feed to confirmed() as certified.
    missing = tuple(r for r in evidence if r.kind!='repeat')
    dropped = infer(edition,trigger,at,missing,complete=True)
    none = confirmed(edition,trigger,at,missing,None)
    # Matched post hoc comparison with an independently preserved count.
    grants_missing = tuple(r for r in evidence if r.kind!='approve')
    grants_dropped = infer(edition,trigger,at,grants_missing,complete=True)
    protected = confirmed(edition,trigger,at,missing,cert)
    grants_protected = confirmed(edition,trigger,at,grants_missing,cert)
    return (certified.combined,full.combined,late.combined,late.direct,
            dropped.combined,none.combined,protected.combined,grants_dropped.combined,
            grants_protected.combined)


NAMES = ('no_initial_default','prefix','prefix_late','direct_late','silent_repeat_loss','no_certificate',
         'count_repeat_loss','silent_grant_loss','count_grant_loss')


def evaluate(folder):
    check(frozen(folder)==json.loads((HERE/'frozen188.json').read_bytes()))
    data,matched_data = [],[]
    collisions = Counter()
    groups,after = set(),set()
    fallback = Counter()
    for edition,row in tasks(folder,False):
        votes = []
        for _,trigger,at,truth,*_ in row.get('jobs',[]):
            values = variants(edition,row['log'],trigger,at)
            votes.append(values)
            event = edition,trigger,truth
            groups.add(event)
            if truth=='check' and any(t<at and k=='approve' for t,k in row['log']):
                after.add(event)
            original = predict(edition,row['log'],trigger,at)
            check(original[3]==values[1])
            if original[2] is None and original[3] is not None:
                fallback[truth] += 1
            if values[1] is None:
                kinds = sorted(k for t,k in row['log'] if t<at and trigger-1<=t<=trigger)
                collisions[edition.document.task+':'+','.join(kinds)] += 1
        data.append((edition,row,votes))
        # Stress test: remove all work predating the first approval. This
        # restriction is for matching only. Keep the full observable history.
        if 'jobs' not in row:
            continue
        first = min((t for t,k in row['log'] if k=='approve'),default=None)
        if first is None:
            continue
        chosen,subset = [],[]
        for job,vote in zip(row['jobs'],votes,strict=True):
            _,trigger,at,*_ = job
            if trigger is not None and trigger>first and at>first:
                chosen.append(job)
                subset.append(predict(edition,row['log'],trigger,at)+vote)
        if chosen:
            matched_data.append((edition,dict(log=row['log'],jobs=chosen),subset))
    return dict(variants=score(data,NAMES)['methods'],unresolved=dict(collisions),
                triggers=len(groups),checks_after=len(after),fallback=dict(fallback),
                after_grant=score(matched_data,METHODS+NAMES))


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    report = evaluate(Path(sys.argv[1]))
    path = HERE/'stress188.json'
    if sys.argv[2:]:
        with path.open('x',encoding='ascii',newline='\n') as f:
            print(json.dumps(report,indent=2),file=f)
    check(report==json.loads(path.read_bytes()))
    for name,m in report['variants'].items():
        print(name,*(tuple(m[k].values()) for k in ('all','pairs','after')),m['revision'])
    print(report['unresolved'])
