"""ORISO retrospective metadata checks, no network and no allegation of an attack."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from statistics import median

from capture import ALL, BASE, CHANGE, FIRST, SECOND


def check(ok, label):
    if not ok:
        raise ValueError(label)


def read(name, digest):
    data = (BASE/name).read_bytes().replace(b'\r\n',b'\n')
    check(hashlib.sha256(data).hexdigest()==digest, name)
    return json.loads(data)


def load():
    events = read('events.json','4508c8086f78320a6daca4a8b2e3f5f4dde48e676000ab5d685f6996ced4b070')
    timeline = read('timeline.json','e400eb0977682a0af39a1f2bbffec7dd8682acfed8f6a7a7000dc91f5c47ede0')
    return events['rows'],timeline['rows']


def seconds(start,end):
    return int((datetime.fromisoformat(end)-datetime.fromisoformat(start)).total_seconds())


def record(row, tl):
    n = row['n']
    check(n==tl['n'] and row['branch']=='dev','branch or issue')
    start, end = row['created'],row['merged']
    check(start<end and row['merge'] and row['head']!=row['merge'], 'timestamps or revision')
    reviews = row['reviews']
    check(all(start<=r[1] for r in reviews), 'review before opening')
    approvals = [r for r in reviews if r[0]=='APPROVED' and r[1]<end]
    same = [r for r in approvals if r[2]==row['head']]
    check(len(same)==1 and tl['approved_matches'] is True, 'approval version')
    _,stamp,_,kind,author = same[0]
    def events(name):
        return sorted(e[1] for e in tl['events'] if e[0]==name)
    check([(e[1],e[2]) for e in tl['events'] if e[0]=='merged']==[(end,row['merge'])],
          'platform outcome')
    changes = tl['dismissals']
    check(events('review_dismissed')==sorted(r[0] for r in changes),'dismissals')
    check(Counter((a[1],a[2]) for a in reviews if a[0]=='DISMISSED')==
          Counter((a[2],a[3]) for a in changes), 'dismissal link')
    check(all(state=='approved' and submitted<lost<stamp and old!=row['head']
              for lost,state,submitted,old,_ in changes), 'dismissal timing')
    runs = tl['runs']
    check(all(r[2]==row['head'] and r[3]=='pull_request' for r in runs), 'run revision')
    queue = events('added_to_merge_queue')
    check(queue and all(start<=t<=end for t in queue),'queue')
    return dict(n=n,review_rows=len(reviews),any_before=int(bool(approvals)),
                approved_version=int(bool(same)),bot=int(kind=='Bot'),
                other_user=int(kind=='User' and author is False),
                unknown=int(kind not in ('Bot','User') or author is None),
                author=int(author is True),at_least_60=int(seconds(stamp,end)>=60),
                late=sum(r[1]>=end for r in reviews),old_approvals=len(changes),
                changed=int(bool(changes)),run_rows=len(runs),
                run_before=int(any(start<=r[1]<stamp for r in runs)),
                run_link=int(any(r[4] for r in runs)),entries=len(queue),
                repeat=int(len(queue)>1),auto_event=int(bool(events('auto_merge_enabled'))),
                before_first=int(stamp<queue[0]),before_last=int(stamp<queue[-1]),
                margin=seconds(stamp,end))


def audit(events,timeline):
    for group in (events,timeline):
        check([r['n'] for r in group]==list(ALL),'selection')
    check(len({x['head'] for x in events})==len(ALL),'reused head')
    times = {r['n']:r['merged'] for r in events}
    check(max(times[i] for i in FIRST)<times[CHANGE]<min(times[i] for i in SECOND),
          'policy chronology')
    records = [record(r,t) for r,t in zip(events,timeline,strict=True)]
    def total(ids):
        selected = [r for r in records if r['n'] in ids]
        result = {k:sum(r[k] for r in selected) for k in selected[0] if k not in ('n','margin')}
        margin = sorted(r['margin'] for r in selected)
        result.update(count=len(margin),margin=[margin[0],median(margin),margin[-1]])
        return result
    return dict(first=total(FIRST),change=total([CHANGE]),second=total(SECOND))


if __name__ == '__main__':
    print(json.dumps(audit(*load()),indent=2))
