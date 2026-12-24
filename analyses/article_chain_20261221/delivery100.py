"""Final read of a passive status after validation. Both clocks are task-relative."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import live100
from live100 import require, ALL


def completed(checked, done_ns):
    """Return a fresh response, even when the previous result is no longer usable."""
    require(type(done_ns) is int and done_ns >= checked['received_ns'])
    result = dict(checked,checked_ns=done_ns,possible=list(checked['possible']))
    if result['decision'] and not result['final'] and done_ns>result['deadline_ns']:
        result.update(possible=list(ALL),reason='overdue')
    return result


class Consumer:
    """One block, sequential receipt. clock must return ns on the task's clock."""
    def __init__(self):
        self.receiver = live100.Receiver()
        self.done = {}

    def update(self, response, parsed_ns, clock):
        require(callable(clock))
        ids = live100.key(response)
        require(type(parsed_ns) is int and parsed_ns >= self.done.get(ids,0))
        checked = self.receiver.update(response,parsed_ns)
        # Read the clock after validation. A later caller must still check freshness.
        result = completed(checked,clock())
        self.done[ids] = result['checked_ns']
        return result


def verify(mode):
    from score100 import read, sha, HERE, timing, choose
    from collections import Counter
    raw = read(mode+'100_agree')
    result = read(mode+'100_sensitivity')
    require(result['trace']==sha(HERE/(mode+'100_agree.json')) and
            raw['prior']==sha(HERE/(mode+'98_trace.json')))
    c = Counter()
    cases = []
    for (uid,log),(other,rows) in zip(read(mode+'98_trace')['runs'][36:],
                                     raw['runs'][36:],strict=True):
        require(uid==other)
        replies,_ = timing(rows,[choose(log,j,'agree') for j in range(0,len(log),4)])
        for j,(i,q,parsed,done) in enumerate(replies):
            deadline = (j+1)*4*live100.STEP+live100.DUE
            final = i==len(log)-1
            reply = dict(decision=True,final=final,received_ns=parsed,deadline_ns=deadline,
                         possible=list(ALL) if q==6 else [q],reason='uncertain' if q==6 else 'issued')
            if final or parsed>deadline:
                reply.update(reason='observation_ended' if final else 'overdue',possible=list(ALL))
            out = completed(reply,done)
            c.update(n=1,overdue=out['reason']=='overdue',parsed_late=parsed>deadline,
                     newly_late=parsed<=deadline<done,
                     extra_withdrawn=len(reply['possible'])==1 and len(out['possible'])!=1,
                     removed_final=final and q!=6,
                     removed_deadline=not final and done>deadline and q!=6)
            if final or done>deadline:
                require(out['possible']==list(ALL))
            if done>deadline:
                start = deadline-live100.DUE
                cases.append(dict(elapsed_parsed_ns=parsed-start,elapsed_done_ns=done-start,
                                  raw=q,was_specific=len(reply['possible'])==1,
                                  now_specific=len(out['possible'])==1))
    require(c['n']==25920 and c['overdue']==result['online']['raw']['deadline'])
    for k in ('removed_final','removed_deadline'):
        require(c[k]==result['online']['removed'][k])
    return dict(counts=c,cases=cases)


if __name__=='__main__':
    from score100 import MODES,stats
    report = {m:verify(m) for m in MODES}
    stats.write('delivery100_result',report,sys.argv[1:])
    for m,r in report.items():
        print(m,r['counts'])
