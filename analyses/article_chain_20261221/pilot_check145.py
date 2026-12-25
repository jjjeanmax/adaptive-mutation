"""Flow-only integration diagnostic on invented timetables. No action, no network."""
from collections import Counter
import sys
import pilot132 as bridge
from request139 import save,digest,HERE,check


class Record:
    def __init__(self,stream):
        self.stream = stream
        self.last = {}

    def update(self,packet):
        answer = self.stream.update(packet)
        if packet['tick']==16:
            self.last[packet['task']] = [answer['current'],answer['interval']]
        return answer


def block(j,trace,parts,small,reverse):
    def task(index,rows):
        return dict(task=f'case{index:08d}',complete=True,events=[
            dict(occurred_ns=t*1000000,received_ns=t*1000000,bytes=b) for t,b in rows])
    rows = [(t,598) for t in (210,620)]
    other = [(t,small) for t in trace]+rows+([(750,598)] if parts==3 else [])
    tasks = [task(0,rows),task(1,other)]
    return dict(session=f'test{j:08d}',until_ns=835000000,tasks=tasks[::-1] if reverse else tasks)


def score():
    import live96
    stats = {}
    j = 0
    with live96.frozen.threadpool_limits(limits=1):
        engine = Record(live96.Stream())
        for size in (295,598):
            for parts in (2,3):
                counts = Counter()
                for trace in ((105,125,145),(115,135,155),(130,145,156)):
                    for reverse in (False,True):
                        snapshot = block(j,trace,parts,size,reverse)
                        response = bridge.estimate(engine,snapshot)
                        rows = bridge.at_use(snapshot,response,60000000)
                        for i,key in enumerate(('case00000000','case00000001')):
                            row = rows[key]
                            expected = 'active' if i==1 and parts==2 else 'quiet'
                            counts[f'{i}/{expected}/{row["label"]}'] += 1
                            counts[f'{i}/heads/{engine.last[key]}'] += 1
                            counts[f'{i}/{row["reason"]}'] += 1
                            check(row['age_bound_ns']==95000000)
                        j += 1
                stats[f'{size}/{parts}'] = counts
    return dict(synthetic=True,n=j,pins={f:digest(HERE/f) for f in
                ('pilot132.py','live96.py','adaptive95.py','pilot_check145.py')},results=stats)


if __name__=='__main__':
    save('pilot_check145',score(),sys.argv[1:])
