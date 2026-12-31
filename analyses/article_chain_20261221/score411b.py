"""Verify the sealed five-run comparison; no time credited from other trials."""
from collections import Counter, defaultdict
from pathlib import Path
import json

from capture403 import require, records
from score411 import timing, metrics, quantiles

HERE = Path(__file__).resolve().parent


def score(rows):
    groups = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    differences = []
    for (name,key,batch), (lab,identity,lines) in zip(rows,records(True),strict=True):
        require((name,key)==(lab,identity))
        for i,j,histories,forecasts,initial,trials in batch:
            q = lines[1][j]
            require(lines[0][i] == 0)
            truth = (1,1<<q)
            require({trial[1][0][0] for trial in trials} == {1,2,3})
            for order, runs in trials:
                control, modified, previous, full, loss = runs
                actual = control[0]
                require(all(x[0] == actual for x in runs))
                delta = ('kept' if initial==actual else 'revoke' if initial==3 else
                         'add' if actual==3 else 'switch')
                tags = ['all',delta,name]
                if actual == 3:
                    tags.append('dual')
                    if q:
                        tags.extend(('dual_diff','dual_q'+str(q)))
                    if histories[0]:
                        tags.append('dual_same_history')
                else:
                    side = actual-1
                    target = (0,q)[side]
                    tags.extend(('individual','line'+str(side),'q'+str(target)))
                    if q:
                        tags.append('individual_diff')
                differences.append((modified[6]-control[6],modified[7]-control[7],
                                    full[6]-previous[6],full[7]-previous[7]))
                old = None
                for arm,run,ctrl in [('previous',previous,control),
                                     ('full',full,control),('loss',loss,control),
                                     ('full_modified',full,modified),('loss_modified',loss,modified)]:
                    timely, clocks = timing(ctrl,run)
                    delays[arm].append(clocks)
                    stat = metrics(run[1],truth,actual,timely)
                    if old is None:
                        old = stat['strict']
                    if arm == 'full':
                        stat.update(gain=int(stat['strict'] and not old),
                                    lost=int(old and not stat['strict']))
                    for tag in tags:
                        groups[tag][arm].update(stat)
    ref = json.loads((HERE/'results411.json').read_bytes())['groups']
    for tag,group in groups.items():
        for arm,cells in group.items():
            previous = ref[tag]['loss' if arm.startswith('loss') else 'full']
            require(all(cells[f] == previous[f] for f in
                        ('n','roster','correct','excluded','incompatible')))
        new = group['full']
        require(new['strict']-group['previous']['strict']==new['gain']-new['lost'])
    comparisons = {}
    for key, times in zip(('sql_read','sql_done','versus_previous_read','versus_previous_done'),
                          zip(*differences,strict=True),strict=True):
        ordered = sorted(times)
        comparisons[key] = [ordered[(len(ordered)*p-1)//100] for p in (5,50,95)]
    return dict(groups=groups, ns={k:quantiles(v) for k,v in delays.items()},
                differences_ns=comparisons)
