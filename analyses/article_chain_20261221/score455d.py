"""Verify confirmed masks separately from late computation."""
from collections import defaultdict
from capture455 import require, WIDTH


def describe(values):
    s = sorted(values)
    return [s[(len(s)-1)//2], s[(95*len(s)-1)//100]]


def timing(records, arms):
    data = defaultdict(lambda:defaultdict(list))
    for _,_,outputs,clocks in records:
        for (_,_,_,_,_), row in zip(outputs,clocks,strict=True):
            for arm, t in zip(('control',*arms),row,strict=True):
                group = data[arm]
                _,_,posted,ready,arrival,confirmed,read,end = t
                group['read_ns'].append(read)
                group['end_ns'].append(end)
                group['read_from_command_ns'].append(read-posted)
                if arm == 'control':
                    continue
                group['ready_ns'].append(ready)
                group['check_ns'].append(confirmed-arrival)
                group['delta_read_ns'].append(read-row[0][6])
                group['delta_end_ns'].append(end-row[0][7])
    return {arm:{k:describe(v) for k,v in x.items()} for arm,x in data.items()}


def new(methods):
    return dict(n=0,before=0,prearrival=0,seen=0,early=0,total_win=0,command_win=0,
                **{m:dict(h=0,e=0,confirmed=0,excluded=0,timely=0) for m in methods})


def score(records, arms, methods, inputs):
    labels = {(src,key):[[r[6] for r in line] for line in raw] for src,key,raw in inputs()}
    metrics = {arm:defaultdict(lambda:new(methods)) for arm in arms}
    for session, (src,key,outputs,clocks) in enumerate(records):
        truth = labels.pop((src,key))
        require(len(outputs) == sum(map(len,truth)))
        for (i,j,d,good,bad), row in zip(outputs,clocks,strict=True):
            q = truth[j][i]
            require(type(q) is int and q in range(6))
            bit = 1 << q
            tags = ['all',src,f'q{q}',f'session_{session}',
                    'pair' if i < min(map(len,truth)) else 'single',
                    'initial' if i < WIDTH else 'steady']
            if not i:
                tags.append('first')
            if not j:
                tags.append('routine')
            if 1 <= d <= WIDTH:
                tags.extend(('affected',f'lag_{d}',f'affected_q{q}'))
            for arm,t in zip(arms,row[1:],strict=True):
                before = prearrival = seen = early = total = command = 0
                if t:
                    before, seen, post, ready, arrival, at, read, _ = t
                    prearrival = int(seen and ready < arrival)
                    total = int(seen and at < min(row[0][6],read,250_000_000))
                    command = int(seen and at < read and at-post < row[0][6]-row[0][2])
                    early = total * command
                masks = bad if arm.endswith('_bad') else good
                stats = [(m,v == bit,not v & bit) for m,v in zip(methods,masks,strict=True)]
                for tag in tags:
                    cell = metrics[arm][tag]
                    cell['n'] += 1
                    cell['before'] += before
                    cell['prearrival'] += prearrival
                    cell['seen'] += seen
                    cell['early'] += early
                    cell['total_win'] += total
                    cell['command_win'] += command
                    for m,h,e in stats:
                        z = cell[m]
                        z['h'] += h
                        z['e'] += e
                        z['confirmed'] += h * seen
                        z['excluded'] += e * seen
                        z['timely'] += h * early
    require(not labels)
    return {arm:dict(v) for arm,v in metrics.items()}


def check(replay, saved, arms, methods):
    require(set(replay) == set(saved) == set(arms))
    for arm, group in saved.items():
        require(group.keys() == replay[arm].keys())
        require(group['all']['n'] == 29190 and group['first']['n'] == 88)
        require(group['affected']['n'] == 1097*WIDTH)
        for tag, cell in group.items():
            ref = replay[arm][tag]
            n = cell['n']
            require(cell.keys() == ref.keys() and n == ref['n'])
            require(0 <= cell['before'] <= cell['seen'] <= n)
            require(0 <= cell['prearrival'] <= cell['seen'])
            require(not arm.startswith('direct') or not cell['before'])
            for key in ('command_win','total_win'):
                require(0 <= cell['early'] <= cell[key] <= cell['seen'])
            require(cell['early'] >= cell['total_win']+cell['command_win']-cell['seen'])
            for m in methods:
                x = cell[m]
                require(x.keys() == ref[m].keys() and all(0 <= k <= n for k in x.values()))
                require(x['h'] == ref[m]['h'] and x['e'] == ref[m]['e'])
                require(x['confirmed'] + x['excluded'] <= cell['seen'])
                require(x['timely'] <= min(x['confirmed'],cell['early']))
                require(x['timely'] >= x['confirmed']+cell['early']-cell['seen'])
                for k,part in (('h','confirmed'),('e','excluded')):
                    require(x[k]+cell['seen']-n <= x[part] <= x[k])
        for total, partitions in (
                ('all',('pair','single')), ('all',('initial','steady')),
                ('all',('r04','r05')), ('all',(f'q{i}' for i in range(6))),
                ('all',(f'session_{i}' for i in range(48))),
                ('affected',(f'lag_{i}' for i in range(1,WIDTH+1))),
                ('affected',(f'affected_q{i}' for i in range(6)))):
            parts = [group[p] for p in partitions if p in group]
            for k,v in group[total].items():
                if k in methods:
                    require(all(x == sum(p[k][j] for p in parts) for j,x in v.items()))
                else:
                    require(v == sum(p[k] for p in parts))
