"""Post hoc error attribution. Uses reference times only after predictions are fixed."""
from bisect import bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys

import live_score127 as c
from live_score127 import v, o, z, a, GRID, require, HERE, sha
import score127b as b
from stale117 import visible, classify

METHODS = ('fresh','strict')


def older(root,mode):
    base, proxy, pins = v.inputs(mode)
    name = mode+'127c_trace'
    require(sha(HERE/(name+'.json')) == c.PINS[mode], 'clock')
    saved = a.load(name,pins)
    records = o.earlier.read(root)
    for record,stream,prior,comparison,item in zip(records,o.streams(records,mode),base,
                                                   proxy,saved,strict=True):
        codes, costs = v.verify(stream,prior,comparison,item)
        times = c.queued(costs,0)
        yield record, {k:[(t,at,r[v.KEYS.index(k)+2]) for (t,at),r in zip(times,codes,strict=True)]
                       for k in METHODS}, [(h['tick'],h['events'],f) for h,f in stream]


def newer(root,mode):
    data,_ = b.restore(root,mode)
    for (record,calls,_),(same,_,_,msgs,_) in zip(b.repeated(data,0),data,strict=True):
        require(record is same, 'mismatched ordering')
        yield record,{k:[(t,at,label) for t,at,_,_,label in calls[k]] for k in METHODS}, [
            (tick,events,frame) for tick,events,frame,*_ in msgs]


def observation_times(messages):
    """Newest event from any activity, not necessarily tied to the reference task."""
    out = {}
    service = client = -1
    for tick, events, frame in messages:
        cut = tick*c.STEP
        for event in events:
            require(0 <= event['occurred_s'] <= event['received_s'] < tick/20, 'future event')
            service = max(service,Decimal(str(event['occurred_s']))*1_000_000_000)
        for part in frame['parts']:
            if part and part['tail']:
                client = max(client,part['tail'][-1][0])
        require(max(service,client) < cut and cut not in out, 'future observation')
        out[cut] = service,client
    return out


def counters():
    return dict(matrix=[Counter() for q in range(6)], at_request=[Counter() for q in range(6)],
                since_change=[Counter() for q in range(6)], total=Counter(),
                opportunity=[Counter() for q in range(6)])


def account(record,answers,grid,stats,seen):
    ref = ts,qs = z.stats.reference(record)
    for key,calls in answers.items():
        cell = stats[key]
        for use,choice in zip(grid,visible(calls,grid),strict=True):
            i = bisect_right(ts,use)-1
            q = qs[i]
            outcome,_,why = classify(ref,use,choice)
            dest = str(choice[2]) if choice else 'absent'
            cell['matrix'][q][dest] += 1
            cell['total'][outcome] += 1
            if outcome == 'wrong':
                cell['at_request'][q][why] += 1
                age = use-ts[i]
                band = ('initial' if not i else 'under_50ms' if age<50_000_000 else
                        'under_250ms' if age<250_000_000 else 'later')
                cell['since_change'][q][band] += 1
                cut = choice[0]
                server, client = seen[cut]
                tag = ('before' if cut <= ts[i] else
                       'both' if min(server,client) >= ts[i] else
                       'service' if server >= ts[i] else
                       'client' if client >= ts[i] else 'neither')
                cell['opportunity'][q][tag] += 1


def compare(root,mode):
    out = {}
    for archive,source,grid,stem,n in [('r04',older,GRID,'127c',72),('r06',newer,b.GRID,'127b',216)]:
        prior = z.read(mode+stem+'_result')
        results = prior['actual']['results'] if archive=='r04' else prior['results']
        stats = {}
        for record,calls,messages in source(root,mode):
            seen = observation_times(messages)
            for name in ('all',record['profile']) if archive=='r06' else ('all',):
                if name not in stats:
                    stats[name] = {k:counters() for k in METHODS}
                account(record,calls,grid,stats[name],seen)
        for k in METHODS:
            expected = results[k]['application' if archive=='r04' else 'grid']
            data = stats['all'][k]
            require(data['total'] == expected['total'] and data['total'].total() == n*len(grid),
                    'overall disagreement')
            for q,row in enumerate(data['matrix']):
                if archive=='r04':
                    truth = Counter(expected['phase'][q])
                else:
                    truth = sum((Counter(cell) for profile,phase,_,cell in expected['cells']
                                 if phase == q),Counter())
                    require(sum((item[k]['matrix'][q] for key,item in stats.items() if key != 'all'),
                                Counter()) == row, 'profile totals')
                require(row.total() == truth.total() and row[str(q)] == truth['correct']
                        and row['6'] == truth['uncertain'] and row['absent'] == truth['absent']
                        and data['at_request'][q].total() == data['since_change'][q].total()
                        == data['opportunity'][q].total() == truth['wrong'], 'matrix disagreement')
        out[archive] = dict(trace=prior['trace'],data=stats)
    return out


if __name__ == '__main__':
    root,mode,*flags = sys.argv[1:]
    require(mode in o.m.MODES,'schedule')
    with localcontext() as ctx:
        ctx.prec = 60
        report = compare(Path(root),mode)
        z.stats.write(mode+'127_availability',report,flags)
        print(mode, [row['data']['all']['strict']['matrix'][5] for row in report.values()])
