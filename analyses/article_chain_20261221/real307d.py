"""307D. Fresh, benign all-GET workload. No network and no training."""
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
from phase_lane_forecast import Forecast, CUTOFF
from phase_lane_links import MS, STEP, DUE, DELAY, UNKNOWN

OUT = HERE / 'real307d.json'
PLAN = '27ce574d7aa518e3f284224be7181af65a4676527804012da40e5bb62496936f'
WEIGHTS = ('60e8f09b3cb8f90483b4b63d6f854b3c7087d6773b62f4fb446189241e31f08e',
           'c0c54f6a10afa7a79eadfb5cbb2d6d55263579774073c94f4d7aec17b1dd4769')
GRID = range(4*STEP, 4_000*MS+1, STEP)
NAMES = ('baseline', 'history', 'admission')
DATA = bytes(range(256))*16
REQUEST = 'GET /sample'
TRUST = 10*MS


def check(ok):
    if not ok:
        raise ValueError('bad 307D trace or data')


def digest(data):
    return sha256(data).hexdigest()


def pins():
    paths = [HERE / name for name in ('real307d.py', 'PLAN307D.md', 'capture307.py')]
    paths += [c.LAB / name for name in ('phase_lane_forecast.py', 'phase_lane_admission.py',
                                        'phase_lane_context.py', 'phase_lane_links.py')]
    result = {p.name: digest(p.read_bytes().replace(b'\r\n', b'\n'))
              for p in paths + [c.OLD, c.MODEL]}
    check(result['PLAN307D.md'] == PLAN and (result[c.OLD.name], result[c.MODEL.name]) == WEIGHTS)
    check(CUTOFF == 8564 and (MS, STEP, DUE, DELAY, UNKNOWN) ==
          (1_000_000, 50*MS, 250*MS, 10*MS, 6))
    return result


def design():
    groups = list(product((1, 2, 4, 8), repeat=2))
    Random(307404).shuffle(groups)
    for x, y in groups:
        parity = (x.bit_length()+y.bit_length()) % 2
        flip = ((x.bit_length()-1)//2 + (y.bit_length()-1)//2) % 2
        yield [x, y], [15, 39][::1-2*parity], flip


def due(group, shift, j):
    return (shift + 125*group*(j//group) + 8*(j%group))*MS


def earlier(cut, previous, server, clients):
    http = [[e['finished'], 200, 0, 0, 0, e['finished']-e['began']]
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
            if valid and now-cut < DUE:
                return j, [codes[slot], codes[2+slot], primary]
            check(primary == UNKNOWN)
            return j, [UNKNOWN]*3
    return -1, [UNKNOWN]*3


def session(models, path, groups, shifts, flip):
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
        for j in range(32):
            pause(due(groups[slot], shifts[slot], j))
            sent = now()
            arrivals.put((slot, keys[slot], REQUEST, sent))
            block = answers[slot].get(timeout=8)
            with lock:
                returned = now()
                clients[slot].append(returned)
            activity = slot ^ flip ^ (j >= 16)
            value = sum(v*v for v in block) if activity else sum(block)
            log.append(dict(sent=sent, returned=returned, value=value,
                            digest=digest(block), used=now()))
        return log

    def publish():
        previous = 0
        for cut in GRID:
            pause(cut)
            with lock:
                opened = now()
                http, replies = earlier(cut, previous, server, clients)
            codes, scores = state.update(cut, http, replies)
            with lock:
                ticks.append(dict(cut=cut, opened=opened, codes=list(codes),
                                  scores=list(scores), ready=now()))
            previous = cut

    with ThreadPoolExecutor(3) as pool:
        future = pool.submit(publish)
        readers = [pool.submit(producer, i) for i in range(2)]
        for _ in range(64):
            channel, key, line, sent = arrivals.get(timeout=8)
            received = now()
            slot = keys.index(key)
            check(line == REQUEST and slot == channel)
            with lock:
                at = now()
                ix, choices = choose(ticks, sent, at, slot, slot == channel)
                chosen = now()
            began = now()
            block = path.read_bytes()
            event = dict(sent=sent, channel=channel, key=key, line=line, received=received,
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
    with tempfile.TemporaryDirectory(prefix='arith307d-') as tmp:
        path = Path(tmp)/'block'
        path.write_bytes(DATA)
        runs = [session(models, path, *spec) for spec in design()]
    return dict(pins=checks, runs=runs, python=platform.python_version(), system=platform.system())


def describe(items):
    items = sorted(items)
    return dict(n=len(items), minimum=items[0], median=median(items),
                p95=items[(len(items)*95-1)//100], maximum=items[-1])


def verify(data, models):
    check(data['pins'] == pins() and len(data['runs']) == 16)
    values = (sum(DATA), sum(pow(v, 2) for v in DATA))
    check(len(set(values)) == 2)
    counts, ns, stats, alerted = Counter(), defaultdict(list), defaultdict(Counter), defaultdict(set)
    observed = set()
    for sn, (run, spec) in enumerate(zip(data['runs'], design(), strict=True)):
        groups, shifts, flip = spec
        logs, server, ticks, keys = (run[k] for k in ('logs', 'server', 'ticks', 'keys'))
        check(len(logs) == len(keys) == len(set(keys)) == 2 and not observed.intersection(keys))
        observed.update(keys)
        check(len(server) == 64 and len(ticks) == len(GRID) and all(len(log)==32 for log in logs))
        clients = [[e['returned'] for e in log] for log in logs]
        previous = 0
        state = Forecast(*models)
        for i, cut in enumerate(GRID):
            row = ticks[i]
            check(row['cut'] == cut and cut <= row['opened'] < row['ready'])
            check(not i or ticks[i-1]['ready'] <= row['opened'])
            http, replies = earlier(cut, previous, server, clients)
            codes, scores = state.update(cut, http, replies)
            check(list(codes) == row['codes'] and list(scores) == row['scores'])
            check(all(0 <= q <= 6 and 0 <= s <= 10000 and (q!=6)==(s>=CUTOFF)
                      for q,s in zip(codes, scores, strict=True)))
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
            g = groups[slot]
            log = logs[slot][j]
            check(log['digest'] == digest(DATA) and
                  values.index(log['value']) == slot ^ flip ^ (j >= 16))
            sent = event['sent']
            check(log['sent'] == sent >= due(g, shifts[slot], j))
            check(not j or logs[slot][j-1]['used'] <= sent)
            check(not k or server[k-1]['finished'] <= event['received'])
            check(sent < event['received'] <= event['at'] <= event['chosen'] <= event['began']
                  < event['finished'] < log['returned'] <= log['used'])
            ix, outputs = choose(ticks, sent, event['at'], slot, True)
            check(event['tick'] == ix and event['choices'] == outputs)
            bins = ['all', 'g'+str(g), 'slot'+str(slot), 'first' if j==0 else 'later',
                    'head' if not j%g else 'inside', 'before' if j<16 else 'after',
                    'activity'+str(values.index(log['value']))]
            if j == 16:
                bins.append('switch')
            if j:
                silence = sent-logs[slot][j-1]['returned']
                ns['gap_g'+str(g)].append(silence)
                if silence >= DUE:
                    bins += ['long', 'long_g'+str(g)]
            if ix < 0:
                bins += ['no_table']
                counts['no_table'] += 1
            else:
                clip = ticks[ix]
                check(clip['cut'] < clip['ready'] < sent-TRUST)
                ns['age_at_entry'].append(event['began']-clip['cut'])
                ns['ready_before'].append(sent-clip['ready'])
                if event['began'] >= clip['cut']+DUE:
                    outputs = [UNKNOWN]*3
                    counts['stale'] += 1
                else:
                    bins += ['fresh', 'fresh_g'+str(g)]
                    latest = [t for t in clients[slot] if t+DELAY < clip['cut']]
                    if not latest or latest[-1] <= clip['cut']-DUE:
                        bins.append('no_recent_reply')
                        check(outputs == [UNKNOWN]*3)
                    else:
                        bins += ['recent', 'recent_g'+str(g)]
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
        check(index == [32,32])
    for name in NAMES:
        check(stats[name+'/all']['n'] == 1024)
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
        if k.split('/')[1] in ('all','g1','g2','g4','g8','first','switch','long','recent'):
            print(k,v)
