"""307F. Fresh, benign all-GET workload. No network and no training."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import platform
from queue import Queue
from random import Random
from secrets import token_hex
from statistics import median
import sys
import tempfile
from threading import Lock
from time import perf_counter_ns, sleep

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture307 as c
from phase_lane_admission import select
from phase_lane_support import evidence, restrict
from phase_lane_forecast import Forecast, CUTOFF
from phase_lane_links import MS, STEP, DUE, DELAY, UNKNOWN

OUT = HERE / 'real307f.json'
PLAN = 'f6f5c66a3f2d3c85746db486e590176ffc933c7e22f12dde3c7a5bb091cfbcdf'
WEIGHTS = ('60e8f09b3cb8f90483b4b63d6f854b3c7087d6773b62f4fb446189241e31f08e',
           'c0c54f6a10afa7a79eadfb5cbb2d6d55263579774073c94f4d7aec17b1dd4769')
NAMES = ('admission', 'restricted')
DATA = [bytes([j+101])*4096 for j in range(25)]
REQUEST = 'GET'
TRUST = 10*MS


def check(ok):
    if not ok:
        raise ValueError('bad 307F trace or data')


def digest(data):
    return sha256(data).hexdigest()


def pins():
    paths = [HERE / name for name in ('real307f.py', 'PLAN307F.md', 'capture307.py')]
    paths += [c.LAB / name for name in ('phase_lane_forecast.py', 'phase_lane_admission.py',
                                        'phase_lane_context.py', 'phase_lane_links.py', 'phase_lane_support.py')]
    result = {p.name: digest(p.read_bytes().replace(b'\r\n', b'\n'))
              for p in paths + [c.OLD, c.MODEL]}
    check(result['PLAN307F.md'] == PLAN and (result[c.OLD.name], result[c.MODEL.name]) == WEIGHTS)
    check(CUTOFF == 8564 and (MS, STEP, DUE, DELAY, UNKNOWN) ==
          (1_000_000, 50*MS, 250*MS, 10*MS, 6))
    return result


def design():
    setups = list(product(('cycle','single','distinct'), (125,87), (0,1)))
    Random(307501).shuffle(setups)
    for mode, interval, reverse in setups:
        yield ['fixed', mode][::1-2*reverse], interval


def resource(mode, j):
    return {'fixed': 0, 'single': 1+int(j>=12), 'cycle': 1+j%2, 'distinct': 1+j}[mode]


def grid(interval):
    return range(4*STEP, (24*interval+50)*MS+1, STEP)


def due(interval, slot, j):
    return (15+24*slot + interval*j)*MS


def update(state, cut, http, replies):
    codes, scores = state.update(cut, http, replies)
    support = [evidence(state.ctx.base.lanes[i], state.ctx.edges, i) for i in range(2)]
    adjusted = [restrict(code, support[i//2], bound=True) for i,code in enumerate(codes[4:])]
    return dict(codes=list(codes), scores=list(scores), support=list(map(list,support)),
                adjusted=adjusted)


def earlier(cut, previous, server, clients):
    http = [[e['finished'], 200, 0, e['obj'], 0, e['finished']-e['began']]
            for e in server if previous <= e['finished'] < cut]
    returns = [[[at, 200] for at in series if previous <= at+DELAY < cut]
               for series in clients]
    return http, returns


def choose(ticks, sent, now, slot, valid):
    for j in range(len(ticks)-1, -1, -1):
        row = ticks[j]
        if row['ready'] < sent - TRUST:
            cut, ready, codes = row['cut'], row['ready'], row['codes']
            primary = select(tuple(codes[4:]), cut, ready, now, slot, 0, bound=valid)
            secondary = select(tuple(row['adjusted']), cut, ready, now, slot, 0, bound=valid)
            return j, [primary, secondary]
    return -1, [UNKNOWN]*2


def session(models, paths, modes, interval):
    labels = {}
    state = Forecast(*models)
    arrivals, answers = Queue(), [Queue(), Queue()]
    keys = [token_hex(16) for _ in range(2)]
    lock = Lock()
    server, clients, ticks = [], [[], []], []
    epoch = perf_counter_ns() + 40*MS

    def now():
        return perf_counter_ns() - epoch

    def pause(at):
        while (wait := at-now()) > 0:
            sleep(wait/1e9)

    def producer(slot):
        log = []
        for j in range(24):
            target = resource(modes[slot], j)
            pause(due(interval, slot, j))
            sent = now()
            arrivals.put((slot, keys[slot], REQUEST, target, sent))
            block = answers[slot].get(timeout=8)
            with lock:
                returned = now()
                clients[slot].append(returned)
            activity = slot ^ (j >= 12)
            value = sum(v*v for v in block) if activity else sum(block)
            log.append(dict(sent=sent, returned=returned, value=value,
                            digest=digest(block), used=now()))
        return log

    def publish():
        previous = 0
        for cut in grid(interval):
            pause(cut)
            with lock:
                opened = now()
                http, replies = earlier(cut, previous, server, clients)
            prediction = update(state, cut, http, replies)
            with lock:
                ticks.append(dict(cut=cut, opened=opened, **prediction, ready=now()))
            previous = cut

    with ThreadPoolExecutor(3) as pool:
        future = pool.submit(publish)
        readers = [pool.submit(producer, i) for i in range(2)]
        for _ in range(48):
            channel, key, line, target, sent = arrivals.get(timeout=8)
            received = now()
            slot = keys.index(key)
            check(line == REQUEST and slot == channel)
            with lock:
                at = now()
                ix, choices = choose(ticks, sent, at, slot, slot == channel)
                chosen = now()
            began = now()
            path = paths[target]
            block = path.read_bytes()
            obj = labels.setdefault(path, len(labels))
            event = dict(sent=sent, target=target, obj=obj, channel=channel, key=key, line=line, received=received,
                         at=at, tick=ix, choices=choices, chosen=chosen, began=began)
            with lock:
                event['finished'] = now()
                server.append(event)
            answers[channel].put(block)
        logs = [reader.result() for reader in readers]
        future.result()
    return dict(keys=keys, server=server, logs=logs, ticks=ticks)


def collect(models):
    checks = pins()
    print('pre-collection', checks, flush=True)
    with tempfile.TemporaryDirectory(prefix='arith307f-') as tmp:
        paths = [Path(tmp)/token_hex(8) for _ in DATA]
        for path, block in zip(paths, DATA, strict=True):
            with path.open('xb') as f:
                f.write(block)
        check(len({p.stat().st_ino for p in paths}) == len(DATA))
        runs = [session(models, paths, *spec) for spec in design()]
    return dict(pins=checks, runs=runs, python=platform.python_version(), system=platform.system())


def describe(items):
    items = sorted(items)
    return dict(n=len(items), minimum=items[0], median=median(items),
                p95=items[(len(items)*95-1)//100], maximum=items[-1])


def verify(data, models):
    check(data['pins'] == pins() and len(data['runs']) == 12)
    values = [(sum(block), sum(v**2 for v in block)) for block in DATA]
    check(len({x for pair in values for x in pair}) == 2*len(DATA))
    counts, ns, stats, alerted = Counter(), defaultdict(list), defaultdict(Counter), defaultdict(set)
    observed = set()
    for sn, (run, spec) in enumerate(zip(data['runs'], design(), strict=True)):
        modes, interval = spec
        labels = {}
        logs, server, ticks, keys = (run[k] for k in ('logs', 'server', 'ticks', 'keys'))
        check(len(logs) == len(keys) == len(set(keys)) == 2 and not observed.intersection(keys))
        observed.update(keys)
        check(len(server) == 48 and len(ticks) == len(grid(interval)) and all(len(log)==24 for log in logs))
        clients = [[e['returned'] for e in log] for log in logs]
        previous = 0
        state = Forecast(*models)
        for i, cut in enumerate(grid(interval)):
            row = ticks[i]
            check(row['cut'] == cut and cut <= row['opened'] < row['ready'])
            check(not i or ticks[i-1]['ready'] <= row['opened'])
            http, replies = earlier(cut, previous, server, clients)
            replay = update(state, cut, http, replies)
            check(all(row[k]==v for k,v in replay.items()))
            check(all(0 <= q <= 6 and 0 <= s <= 10000 and (q!=6)==(s>=CUTOFF)
                      for q,s in zip(row['codes'], row['scores'], strict=True)))
            ns['computed'].append(row['ready']-row['opened'])
            ns['published'].append(row['ready']-cut)
            counts['over_50ms'] += row['ready'] >= cut+STEP
            counts['over_250ms'] += row['ready'] >= cut+DUE
            previous = cut
        index = [0,0]
        for k, event in enumerate(server):
            channel = event['channel']
            slot = keys.index(event['key'])
            check(event['line'] == REQUEST and slot == channel)
            j = index[slot]
            index[slot] += 1
            mode = modes[slot]
            target = resource(mode, j)
            check(event['target'] == target and event['obj']==labels.setdefault(target,len(labels)))
            log = logs[slot][j]
            check(log['digest'] == digest(DATA[target]) and
                  values[target].index(log['value']) == slot ^ (j >= 12))
            sent = event['sent']
            check(log['sent'] == sent >= due(interval, slot, j))
            check(not j or logs[slot][j-1]['used'] <= sent)
            check(not k or server[k-1]['finished'] <= event['received'])
            check(sent < event['received'] <= event['at'] <= event['chosen'] <= event['began']
                  < event['finished'] < log['returned'] <= log['used'])
            ix, outputs = choose(ticks, sent, event['at'], slot, True)
            check(event['tick'] == ix and event['choices'] == outputs)
            nameplate = f'{interval}_{mode}'
            bins = ['all', str(interval), mode, nameplate, 'slot'+str(slot)]
            if mode == 'single':
                section = 'initial' if j<12 else 'change' if j==12 else 'rest'
                bins.extend([section,nameplate+'_'+section])
            if ix < 0:
                counts['no_table'] += 1
                check(outputs == [UNKNOWN]*2)
            else:
                clip = ticks[ix]
                check(clip['cut'] < clip['ready'] < sent-TRUST)
                ns['age_at_entry'].append(event['began']-clip['cut'])
                ns['ready_before'].append(sent-clip['ready'])
                if event['began'] >= clip['cut']+DUE:
                    outputs = [UNKNOWN]*2
                    counts['stale'] += 1
                support = clip['support'][slot]
                check(support[0] == support[1])
                bins.append('support' if support[0] else 'unsupported')
                if support[0]:
                    counts[nameplate+'_supported'] += 1
                if mode == 'single' and j==12:
                    counts['supported_first_new'] += support[0]
            check(outputs[0]==outputs[1] or (outputs[0] in (1,3) and outputs[1]==6))
            ns['sent_to_choice'].append(event['chosen']-sent)
            ns['select'].append(event['chosen']-event['at'])
            for name, code in zip(NAMES, outputs, strict=True):
                key = 'right' if code == 0 else 'unknown' if code == 6 else 'wrong'
                if key == 'wrong':
                    alerted[name].add(sn)
                for tag in bins:
                    cell = stats[name+'/'+tag]
                    cell['n'] += 1
                    cell[key] += 1
                    if key == 'wrong':
                        cell['q'+str(code)] += 1
        check(index == [24,24])
    for name in NAMES:
        check(stats[name+'/all']['n'] == 576)
        counts['sessions_with_false_alert_'+name] = len(alerted[name])
    return dict(counts=dict(counts), timings_ns={k:describe(v) for k,v in ns.items()},
                scores={k:dict(v) for k,v in stats.items()})


if __name__ == '__main__':
    models = c.load()
    if sys.argv[1:] == ['--collect']:
        check(not OUT.exists())
        data = collect(models)
        data['summary'] = verify(data, models)
        with OUT.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(data, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    else:
        check(len(sys.argv)==1)
    raw = OUT.read_bytes().replace(b'\r\n', b'\n')
    data = json.loads(raw)
    result = verify(data, models)
    check(result == data['summary'])
    print(digest(raw))
    print(result['counts'], result['timings_ns'])
    for k,v in sorted(result['scores'].items()):
        if k.split('/')[1] in ('all','change') or '_' in k:
            print(k,v)
