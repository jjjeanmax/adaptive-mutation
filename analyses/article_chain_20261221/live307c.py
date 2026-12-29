"""307C. Local dispatch before real read-only handlers. No network."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import multiprocessing as mp
from multiprocessing.connection import wait
from pathlib import Path
import platform
from random import Random
from secrets import token_hex
from statistics import median
import sys
import tempfile
from time import perf_counter_ns as clock, sleep

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_lane_admission import select

OUT = HERE / 'live307c.json'
PLAN = 'f9bdb5e8ab8f8714aeacb5b0c44e1a6e063370e96076038a33e1a501f5c72bf5'
MS = 1_000_000
DUE = 250 * MS
DATA = bytes(range(256)) * 16
REQUEST = ('GET /sample', 'POST /sample')


def check(ok):
    if not ok:
        raise ValueError('307C integrity or timing violation')


def digest(data):
    return sha256(data).hexdigest()


def pins():
    paths = (HERE / 'PLAN307C.md', HERE / 'live307c.py',
             LAB / 'phase_lane_admission.py', LAB / 'phase_lane_links.py')
    hashes = {p.name: digest(p.read_bytes().replace(b'\r\n', b'\n')) for p in paths}
    check(hashes['PLAN307C.md'] == PLAN)
    return hashes


def design():
    order = Random(307311)
    codes = Random(307312)
    for _ in range(12):
        pairs = [(0, 0), (0, 1), (1, 0), (1, 1)]
        delay = [0, 0, 1, 1]
        order.shuffle(pairs)
        order.shuffle(delay)
        for pair, later in zip(pairs, delay, strict=True):
            yield codes.sample(range(6), 4), pair, later


def take(port):
    check(port.poll(10))
    return port.recv()


def source(port):
    key = take(port)
    port.send(True)
    log = []
    for _ in range(48):
        op, delay = take(port)
        if delay:
            sleep(.002)
        line = REQUEST[op]
        sent = clock()
        port.send((line, key))
        value = take(port)
        log.append(dict(sent=sent, end=clock(), line=line, value=value))
    port.send(log)


def get(path):
    start = clock()
    block = path.read_bytes()
    return start, digest(block), sum(block)


def post(path):
    start = clock()
    block = path.read_bytes()
    return start, digest(block), sum(k*v for k, v in enumerate(block, 1))


def method(line):
    return {'GET /sample': 0, 'POST /sample': 1}.get(line)


def owner(keys, key, channel):
    slot = keys.index(key) if key in keys else None
    return slot, slot == channel


def point(snapshot, now, slot, op, good):
    return select(tuple(snapshot['codes']), snapshot['cut'], snapshot['ready'],
                  now, slot, op, bound=good)


def controls(snapshots, now, keys, slot, op):
    fresh = snapshots[-1]
    alt, good = owner(keys, keys[1-slot], slot)
    empty, known = owner(keys, None, slot)
    result = dict(
        get_only=point(fresh, now, slot, 0, True),
        first_only=point(fresh, now, 0, op, True),
        no_method=point(fresh, now, slot, None, True),
        missing=point(fresh, now, empty, op, known),
        mismatch=point(fresh, now, alt, op, good),
        blind_swap=point(fresh, now, alt, op, True),
        fixed_q0=point(dict(fresh, codes=[0]*4), now, slot, op, True),
        fixed_q0_swap=point(dict(fresh, codes=[0]*4), now, alt, op, True))
    if len(snapshots) > 6:
        result['stale'] = point(snapshots[-7], now, slot, op, True)
    return result


def accept(path, snapshots, port, channel, keys):
    line, context = take(port)
    received = clock()
    slot, good = owner(keys, context, channel)
    op = method(line)
    now = clock()
    result = point(snapshots[-1], now, slot, op, good)
    chosen = clock()
    compare = controls(snapshots, now, keys, slot, op)
    registered = clock()
    began, block, value = {'GET /sample': get, 'POST /sample': post}[line](path)
    finished = clock()
    port.send(value)
    return dict(line=line, key=context, channel=channel, received=received, now=now,
                chosen=chosen, result=result, compare=compare, registered=registered,
                began=began, block=block, finished=finished)


def collect():
    fixed = pins()
    print('pre-collection', fixed, flush=True)
    ctx = mp.get_context('spawn')
    keys = [token_hex(16) for _ in range(2)]
    links, jobs, snapshots, records = [], [], [], []
    with tempfile.TemporaryDirectory(prefix='arith307c-') as tmp:
        path = Path(tmp)/'block'
        path.write_bytes(DATA)
        try:
            for key in keys:
                link, remote = ctx.Pipe()
                p = ctx.Process(target=source, args=(remote,))
                p.start()
                remote.close()
                jobs.append(p)
                links.append(link)
                link.send(key)
            check(all(take(p) for p in links))
            epoch = clock() + 10*MS
            for j, (table, pair, later) in enumerate(design()):
                deadline = epoch + j*50*MS
                sleep(max(0, deadline - clock()) / 1e9)
                cut = clock()
                snapshot = dict(cut=cut, codes=list(table))
                snapshot['ready'] = clock()
                snapshots.append(snapshot)
                release = clock()
                for i, link in enumerate(links):
                    link.send((pair[i], i == later))
                pending = links.copy()
                arrivals = []
                while pending:
                    available = wait(pending, 10)
                    check(available)
                    for link in available:
                        arrivals.append(accept(path, snapshots, link, links.index(link), keys))
                        pending.remove(link)
                records.append(dict(release=release, arrivals=arrivals))
            logs = [take(p) for p in links]
            for p in jobs:
                p.join(5)
                check(p.exitcode == 0)
        finally:
            for link in links:
                link.close()
            for p in jobs:
                if p.is_alive():
                    p.terminate()
                    p.join(2)
    return dict(pins=fixed, keys=keys, epoch=epoch, snapshots=snapshots, records=records,
                logs=logs, python=platform.python_version(), system=platform.system())


def summarize(values):
    seq = sorted(values)
    return dict(n=len(seq), minimum=seq[0], median=median(seq),
                p95=seq[(len(seq)*95-1)//100], maximum=seq[-1])


def verify(data):
    check(data['pins'] == pins())
    keys = data['keys']
    check(len(keys) == len(set(keys)) == len(data['logs']) == 2)
    check(all(len(log) == 48 for log in data['logs']))
    seq = data['snapshots']
    check(len(seq) == len(data['records']) == 48)
    count, times, scores = Counter(), defaultdict(list), defaultdict(Counter)
    expected = [sum(DATA), sum(DATA[k] * (k+1) for k in range(len(DATA)))]
    check(len(set(expected)) == 2)
    for j, (table, pair, _) in enumerate(design()):
        clip, record = seq[j], data['records'][j]
        cut, ready = clip['cut'], clip['ready']
        check(clip['codes'] == table and len(set(table)) == 4)
        check(data['epoch'] + j*50*MS <= cut <= ready < record['release'])
        if j:
            times['between_cuts'].append(cut-seq[j-1]['cut'])
            check(max(e['finished'] for e in data['records'][j-1]['arrivals']) < cut)
        calls = record['arrivals']
        check(sorted(e['channel'] for e in calls) == [0, 1])
        check(calls[0]['finished'] < calls[1]['received'])
        count['first_is_0'] += calls[0]['channel'] == 0
        count['same_get_pairs'] += pair == (0, 0)
        for e in calls:
            channel = e['channel']
            log = data['logs'][channel][j]
            check(e['block'] == digest(DATA) and log['line'] == e['line'] == REQUEST[pair[channel]])
            actual = expected.index(log['value'])
            check(actual == pair[channel])
            truth = table[2*channel+actual]
            slot, bound = owner(keys, e['key'], channel)
            op, now = method(e['line']), e['now']
            check(bound and record['release'] <= log['sent'] < e['received'] <= now <
                  e['chosen'] <= e['registered'] < e['began'] < e['finished'] < log['end'])
            check(e['result'] == point(clip, now, slot, op, bound))
            check(e['compare'] == controls(seq[:j+1], now, keys, slot, op))
            check(point(clip, cut+DUE, slot, op, True) == 6)
            check(point(clip, ready, slot, op, True) == 6)
            count['before_handler'] += e['chosen'] < e['began']
            count['fresh_at_entry'] += e['began'] - cut < DUE
            if pair == (0, 0):
                count['same_get_right'] += e['result'] == truth
            for name, result in dict(live=e['result'], **e['compare']).items():
                target = 0 if name.startswith('fixed_q0') else truth
                scores[name]['unknown' if result == 6 else 'right' if result == target else 'wrong'] += 1
            if j >= 6:
                times['older_cut'].append(now-seq[j-6]['cut'])
            times['cut_to_choice'].append(e['chosen']-cut)
            times['sent_to_choice'].append(e['chosen']-log['sent'])
            times['choice_to_entry'].append(e['began']-e['chosen'])
            times['select_call'].append(e['chosen']-now)
    return dict(count=dict(count), scores={k:dict(v) for k, v in scores.items()},
                timings_ns={k:summarize(v) for k, v in times.items()})


if __name__ == '__main__':
    if sys.argv[1:] == ['--collect']:
        check(not OUT.exists())
        dataset = collect()
        dataset['summary'] = verify(dataset)
        with OUT.open('x', encoding='utf-8', newline='\n') as handle:
            json.dump(dataset, handle, sort_keys=True, separators=(',', ':'))
            handle.write('\n')
    else:
        check(len(sys.argv) == 1)
    raw = OUT.read_bytes().replace(b'\r\n', b'\n')
    data = json.loads(raw)
    check(data['summary'] == verify(data))
    print(digest(raw))
    print(json.dumps(data['summary'], indent=2))
