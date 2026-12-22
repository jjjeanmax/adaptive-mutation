"""Replay both independent monotonic reads on the recorded clocks, without retiming."""
from collections import Counter

from audit import ALL, BASE, INDEX, AGE, archive, validate, check
from workflow_phase_review.task_live_handoff import finish


def replay(folder):
    rows,owners,effects = archive(folder)
    c = Counter(n=0,expired_during_check=0,withheld_at_use=0)
    for spec,row,ref,got in rows:
        audited = validate(spec,row,ref,got,owners,effects)
        for job,t in zip(ref['jobs'],audited,strict=True):
            tx = job['tx']
            raw = row['estimates'][tx]
            ack = got['receipts'][tx]
            identity = (ref['session'],row['prefix']['epoch'],job['task'],tx)
            stamps = iter((ack['checked'],ack['computed']))
            token = finish(raw,identity,ack['local'],ack['initial'],ack['actual'],ack['anchor'],
                           ack['accepted'],ack['start']+AGE,clock=lambda:next(stamps))
            live = token.current(identity,ack['actual'],active=True,clock=lambda:ack['begin'])
            check(list(live)==t['choices']['live'],'use-time disagreement')
            c.update(n=1,expired_during_check=int(token.reason=='expired_during_check'),
                     withheld_at_use=int(live==tuple(ALL) and token.phases!=tuple(ALL)))
    return c


if __name__=='__main__':
    for name in INDEX:
        print(name,replay(BASE/name))
