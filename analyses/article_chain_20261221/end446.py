"""Passive inventory of archived end points and a local CPython control.

Do not execute archive members. The live control has no network or filesystem I/O.
Only the aggregate writer at the end persists a summary.
"""
from collections import Counter, defaultdict
from concurrent.futures import Future
from hashlib import sha256
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
import tarfile
import threading
from time import perf_counter_ns as now, sleep

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from capture402 import require

LIMIT = 250_000_000
KINDS = ('ok', 'error', 'retry_error', 'retry_return', 'cancel_queued',
         'cancel_denied', 'cancel_cooperative')
MODES = ('first_return', 'first_exit', 'future', 'lost', 'slot_only')
BLOCKS = 24


def ns(t):
    return round(t * 1_000_000_000)


def sources():
    out = {}
    for name, (file, pin, _) in c.PINS.items():
        with c.safe(c.ROOT/file).open('rb') as raw:
            require(sha256(raw.read()).hexdigest() == pin)
            raw.seek(0)
            with tarfile.open(fileobj=raw, mode='r|gz') as arc:
                for m in arc:
                    if not (m.isfile() and m.name.endswith('/source_snapshot/testbed.py')):
                        continue
                    data = arc.extractfile(m).read()
                    lines = data.decode('utf-8-sig').splitlines()

                    def index(x):
                        n, = [i for i, line in enumerate(lines, 1) if x in line]
                        return n

                    d = dict(sha256=sha256(data).hexdigest(),
                             snapshot=index('def snapshot()'),
                             observe=index('observer = observer_factory'),
                             mark=index("else 'agent_stopped'"),
                             last=index("return {'run_id':run_id,'lab_id'"),
                             invoke=index('try: fn()'))
                    view = ''.join(v.split('#')[0] for v in lines[d['snapshot']-1:d['observe']-1])
                    require('w.events' in view and 'w.mutations' in view)
                    require(all(s not in view for s in ('episodes', 'truth', 'clients')))
                    if name != 'r04':
                        d.update(caller=index('def agent()'), end=index("'ended_s':w.now()"),
                                 include=index("'episodes':episodes[:]"))
                        require(d['mark'] + 1 == d['caller'] < d['end'] < d['last'] < d['include'])
                        require(lines[d['end']-2].strip() == 'agent_episode()')
                        require('stop.wait(episode_rest' in lines[d['end']+2])
                    else:
                        require(d['mark'] + 2 == d['invoke'] and 'episodes.append' not in ''.join(lines))
                    out[name] = d
                    break
    require(len(out) == 3)
    return out


def series(values):
    if not values:
        return None
    s = sorted(values)
    return dict(n=len(s), min=s[0], median=s[(len(s)-1)//2],
                p95=s[(95*len(s)-1)//100], max=s[-1])


def archives():
    sources_checked = sources()
    totals = defaultdict(Counter)
    times = defaultdict(lambda: defaultdict(list))
    for src, _, row, _ in c.inputs(False):
        end = ns(row['observation_end_s'])
        require(row['clock'] == 'common_monotonic_in_one_process' and ns(row['end_s']) >= end)
        # Possible post-call events, without reading any truth or planned durations.
        episodes = [(ns(e['started_s']), ns(e['ended_s'])) for e in row.get('episodes', ())]
        require(all(a < b for a, b in episodes))
        require(all(x[1] < y[0] for x, y in zip(episodes, episodes[1:])))
        returns = [ns(e['time_s']) for e in row['clients'] if e['actor'] == 'agent']
        # Retrospective scoring. No archived return is a retirement decision.
        truth = row['truth']
        targets = []
        for j, entry in enumerate(truth[1:], 1):
            t = ns(entry['time_s'])
            if t >= end or entry['state']:
                continue
            require(entry['reason'] == 'agent_stopped')
            nxt = ns(truth[j+1]['time_s']) if j+1 < len(truth) else end
            targets.append((t, min(t + LIMIT, end, nxt)))
        require(len(targets) <= 1 or src != 'r04')
        marks = [(a, b, j) for j, (a, b) in enumerate(episodes) if b < end]
        require((len(marks) == len(targets)) if src != 'r04' else not episodes)
        for group in (src, 'total'):
            z, d = totals[group], times[group]
            z.update(records=1, stops=len(targets), invocations_logged=len(episodes),
                     finishes_in_archive_window=len(marks),
                     post_horizon=len(episodes)-len(marks))
            for j, (t, cut) in enumerate(targets):
                prev = max(x for x in returns if x < t)
                require(not any(t <= x < cut for x in returns))
                d['last_operation_lead_ns'].append(t-prev)
                d['window_ns'].append(cut-t)
                z['short'] += cut-t < LIMIT
                if src == 'r04':
                    continue
                a, b, k = marks[j]
                require(a <= prev < t < b < cut)
                d['post_call_lag_ns'].append(b-t)
                d['remaining_ns'].append(cut-b)
                for ms in (1, 10, 25, 50, 100, 200, 250):
                    z[f'fits_{ms}ms'] += b+ms*1_000_000 < cut
                if k+1 < len(episodes) and episodes[k+1][0] < end:
                    z['reused'] += 1
                    require(episodes[k+1][0] >= cut)
                    d['reuse_after_cut_ns'].append(episodes[k+1][0]-cut)
    all_rows = totals['total']
    require((all_rows['records'], all_rows['stops'], all_rows['reused']) == (276, 809, 773))
    return dict(sources=sources_checked, rows=dict(totals), clocks={
        s:{k:series(v) for k,v in d.items()} for s,d in times.items()})


class TrialError(Exception):
    pass


class CancelledAtBoundary(Exception):
    pass


def attempt(mode):
    # Synchronous work only. No children are enrolled in this control.
    value = sum(range(300))
    if mode == 'error':
        raise TrialError
    if mode == 'cancel':
        raise CancelledAtBoundary
    if mode == 'repeat':
        return None
    return value


def schedule(slot):
    rng = Random(4460+slot)
    for _ in range(BLOCKS):
        yield from rng.sample(KINDS, len(KINDS))

def experiment():
    feed = SimpleQueue()
    state = threading.local()
    start = threading.Barrier(2)
    witness, issued, events, failures = {}, {}, Counter(), []
    clock = threading.Lock()
    complete = []

    def sensor(code, offset, *_):
        if code is attempt.__code__:
            feed.put(('return', state.key, now()))

    def unwind(code, offset, *_):
        if code is attempt.__code__:
            feed.put(('unwind', state.key, now()))

    def worker(slot):
        try:
            last = None
            previous = None
            start.wait(timeout=5)
            for serial, kind in enumerate(schedule(slot)):
                key = (slot, serial)
                state.key = key
                job = Future()
                box = []

                def stamp(f):
                    box.append(now())

                def signal(f, current=key):
                    feed.put(('final', current, now()))

                job.add_done_callback(stamp)
                job.add_done_callback(signal)
                opened = now()
                feed.put(('open', key, opened))
                if last is not None:
                    # An extra copy of a previous final, arriving after slot reuse.
                    previous.add_done_callback(last)
                lower = now()
                if kind == 'cancel_queued':
                    require(job.cancel())
                    require(not job.set_running_or_notify_cancel())
                else:
                    require(job.set_running_or_notify_cancel())
                    if kind == 'cancel_denied':
                        require(not job.cancel())
                    if kind in ('retry_return', 'retry_error'):
                        if kind == 'retry_return':
                            require(attempt('repeat') is None)
                        else:
                            try:
                                attempt('error')
                            except TrialError:
                                pass
                            else:
                                raise AssertionError('missing failure')
                        # Real open interval. No acknowledgement from the observer.
                        sleep(0.002)
                    try:
                        value = attempt({'error':'error', 'cancel_cooperative':'cancel'}.get(kind))
                    except (TrialError, CancelledAtBoundary) as exc:
                        lower = now()
                        job.set_exception(exc)
                    else:
                        lower = now()
                        job.set_result(value)
                require(len(box) == 1 and lower <= box[0] and job.done())
                if kind == 'cancel_queued':
                    require(job.cancelled())
                elif kind == 'error':
                    require(type(job.exception()) is TrialError)
                elif kind == 'cancel_cooperative':
                    require(type(job.exception()) is CancelledAtBoundary)
                else:
                    require(job.result() == 44850)
                with clock:
                    witness[key] = (kind, lower, box[0], opened)
                last, previous = signal, job
        except BaseException as e:
            failures.append(e)

    def receiver():
        # No outcome, phase, label, scenario or reference time is consumed here.
        active = {}
        dropped = set()
        seq = Counter()
        while True:
            msg = feed.get()
            if msg is None:
                break
            event, key, sent = msg
            slot, gen = key
            events[event] += 1
            if event == 'open':
                require(gen == seq[slot])
                seq[slot] += 1
                active[slot] = key
                if gen % 4 == 0:
                    dropped.add(key)
                continue
            current = active[slot]
            if event == 'final':
                if key != current:
                    events['stale'] += 1
                modes = ['slot_only']
                if current == key:
                    modes.append('future')
                    if key not in dropped:
                        modes.append('lost')
            else:
                require(key == current)
                modes = ['first_exit'] + (['first_return'] if event == 'return' else [])
            for arm in modes:
                issued.setdefault((current,arm), (key, sent, now()))
        complete.append(True)

    m = sys.monitoring
    tool = next(i for i in (3,4) if m.get_tool(i) is None)
    ev = m.events
    m.use_tool_id(tool, 'lab02-end446')
    try:
        m.register_callback(tool, ev.PY_RETURN, sensor)
        m.register_callback(tool, ev.PY_UNWIND, unwind)
        m.set_local_events(tool, attempt.__code__, ev.PY_RETURN)
        m.set_events(tool, ev.PY_UNWIND)
        read = threading.Thread(target=receiver)
        read.start()
        workers = [threading.Thread(target=worker, args=(slot,)) for slot in (0,1)]
        for t in workers:
            t.start()
        for t in workers:
            t.join()
        feed.put(None)
        read.join()
    finally:
        m.set_local_events(tool, attempt.__code__, 0)
        m.set_events(tool, 0)
        m.register_callback(tool, ev.PY_RETURN, None)
        m.register_callback(tool, ev.PY_UNWIND, None)
        m.free_tool_id(tool)
    if failures:
        raise failures[0]
    require(complete == [True])
    require(len(witness) == len(KINDS)*BLOCKS*2)
    counts, latencies = defaultdict(lambda: defaultdict(Counter)), defaultdict(list)
    for key, (kind, lower, upper, opened) in witness.items():
        require(opened <= lower)
        following = witness.get((key[0], key[1]+1))
        latencies['reference_width_ns'].append(upper-lower)
        for arm in MODES:
            first = issued.get((key, arm))
            label = 'missing'
            premature = False
            if first is not None:
                source, sent, got = first
                require(sent <= got)
                premature = sent < lower
                if source != key:
                    label = 'wrong_key'
                elif got < lower:
                    label = 'early'
                elif got < upper:
                    label = 'overlap'
                elif got < lower+LIMIT:
                    label = 'on_time'
                else:
                    label = 'late_or_edge'
                if arm == 'future':
                    require(source == key and sent >= upper)
                    latencies['delay_upper_ns'].append(got-lower)
                    latencies['delay_lower_ns'].append(got-upper)
                    if following is not None:
                        require(sent <= following[3])
                        latencies['next_open_minus_receive_ns'].append(following[3]-got)
            for group in (kind, 'total'):
                d = counts[group][arm]
                d[label] += 1
                d['emitted_before_commit'] += premature
                if following is not None:
                    d['reused'] += 1
                    if label == 'on_time' and got < following[3]:
                        d['on_time_before_reuse'] += 1
    return dict(python=sys.version.split()[0], blocks_per_worker=BLOCKS,
                events=events, scores={k:dict(v) for k,v in counts.items()},
                clocks={k:series(v) for k,v in latencies.items()})


def validate(live):
    n = BLOCKS*2
    require(live['blocks_per_worker'] == BLOCKS)
    expect = dict(open=7*n, stale=7*n-2, final=14*n-2, unwind=3*n, **{'return':5*n})
    require(live['events'] == expect)
    categories = ('early','overlap','on_time','late_or_edge','wrong_key','missing')
    scores = live['scores']
    for arm in MODES:
        numbers = Counter()
        for k in KINDS:
            group = scores[k][arm]
            require(sum(group.get(t,0) for t in categories) == n)
            require(group.get('on_time_before_reuse',0) <= min(group['reused'],group.get('on_time',0)))
            numbers.update(group)
        require(numbers == scores['total'][arm])
        require(numbers['reused'] == 7*n-2)
    totals = scores['total']
    require(totals['slot_only']['wrong_key'] == 7*n-2)
    require(totals['lost']['missing'] == 2*((7*BLOCKS+3)//4))
    require(totals['first_return']['missing'] == 3*n)
    require(totals['first_exit']['missing'] == n)
    require(live['clocks']['delay_upper_ns']['n'] == 7*n)
    require(live['clocks']['next_open_minus_receive_ns']['n'] == 7*n-2)



def use_control():
    """A local in-memory service commits the mask actually consumed in each arm."""
    from capture445 import training
    (_, predict), summary = training()
    histories = [tuple(((o, False), None) for o in h) for h in ('GCG', 'OCG')]
    masks = [predict(h, 'O')[3] for h in histories]
    require(masks == [4, 1])
    failures, actual, oracle = [], {}, {}
    monitor = threading.Lock()
    channel = SimpleQueue()
    start = threading.Barrier(2)
    cells = [None, None]
    stamps = {}

    def retire():
        while True:
            key = channel.get()
            if key is None:
                return
            with monitor:
                slot = key[0]
                if cells[slot] is not None and cells[slot][0] == key:
                    cells[slot] = None
                stamps[key] = now()

    def commit(key, hist):
        # The same request reads a single copy of the slot under lock. The
        # service stores the chosen mask in one sink per rule without waiting
        # for the completion consumer. No actor, label or future outcome.
        with monitor:
            sampled = now()
            pair = cells[key[0]]
            plain = pair
            strict = pair if pair is not None and pair[0] == key else None
            filled = strict if strict is not None else (key, predict(hist, 'O')[3])
            for rule, chosen in (('plain', plain), ('strict', strict), ('inline', filled)):
                actual[key, rule] = chosen
            return sampled, now()

    def worker(slot):
        try:
            rng = Random(44610+slot)
            start.wait(timeout=5)
            i = 0
            for block in range(BLOCKS):
                for rest, present in rng.sample([(0,0), (0,1), (1,0), (1,1)], 4):
                    old, key = (slot,2*i), (slot,2*i+1)
                    i += 1
                    prev = rng.randrange(2)
                    curr = prev if block % 2 == 0 else 1-prev
                    first = Future()
                    first.add_done_callback(lambda _, k=old: channel.put(k))
                    require(first.set_running_or_notify_cancel())
                    with monitor:
                        cells[slot] = (old, predict(histories[prev], 'O')[3])
                    first.set_result(None)
                    if rest:
                        sleep(.001)
                    second = Future()
                    second.add_done_callback(lambda _, k=key: channel.put(k))
                    require(second.set_running_or_notify_cancel())
                    if present:
                        with monitor:
                            cells[slot] = (key, predict(histories[curr], 'O')[3])
                    read, done = commit(key, histories[curr])
                    second.set_result(None)
                    with monitor:
                        oracle[key] = (old, rest, present, masks[prev], masks[curr], read, done)
        except BaseException as e:
            failures.append(e)

    reader = threading.Thread(target=retire)
    reader.start()
    jobs = [threading.Thread(target=worker, args=(slot,)) for slot in (0,1)]
    for thread in jobs:
        thread.start()
    for thread in jobs:
        thread.join()
    channel.put(None)
    reader.join()
    if failures:
        raise failures[0]
    require(len(oracle) == 8*BLOCKS and len(stamps) == 2*len(oracle))
    require(len(actual) == 3*len(oracle))
    by_mode, delays, spans = defaultdict(Counter), defaultdict(list), []
    for key, (old, rest, present, prev, curr, read, done) in oracle.items():
        name = f'wait_{rest}ms_ready_{present}'
        d = by_mode[name]
        d['n'] += 1
        d['same_mask'] += prev == curr
        d['observed_after_read'] += stamps[old] > read
        delays[name].append(stamps[old]-read)
        spans.append(done-read)
        require(stamps[key] >= done)
        for tag in ('plain','strict','inline'):
            answer = actual[key,tag]
            if answer is None:
                d[tag+'_unknown'] += 1
            elif answer[0] == key:
                require(answer[1] == curr)
                d[tag+'_current'] += 1
            else:
                require(tag == 'plain' and answer == (old,prev))
                d[tag+'_stale'] += 1
                d[tag+'_stale_different'] += prev != curr
    return dict(training=summary, masks=masks, rows=dict(by_mode), commit_ns=series(spans),
                retire_minus_read_ns={k:series(v) for k,v in delays.items()})


def validate_use(doc):
    for rest in (0,1):
        for present in (0,1):
            d = Counter(doc['rows'][f'wait_{rest}ms_ready_{present}'])
            n = 2*BLOCKS
            require(d['n'] == d['inline_current'] == n and d['same_mask'] == BLOCKS)
            require(d['strict_current'] == d['plain_current'] == n*present)
            require(d['strict_unknown'] == n*(1-present))
            require(d['plain_unknown'] + d['plain_stale'] == n*(1-present))
            require(d['plain_stale_different'] <= min(BLOCKS,d['plain_stale']))
            require(d['strict_stale'] == d['inline_stale'] == 0)
    require(doc['commit_ns']['n'] == 8*BLOCKS)


# End of the optional consumption experiment.

def source_hash():
    return sha256(Path(__file__).read_bytes().replace(b'\r\n', b'\n')).hexdigest()


if __name__ == '__main__':
    require(sys.argv[1:] in (['--collect'], ['--verify'], ['--archive'], ['--use']))
    path = HERE/'end446.json'
    if sys.argv[1:] == ['--archive']:
        print(archives())
    elif sys.argv[1:] == ['--collect']:
        require(not path.exists())
        doc = dict(archives=archives(), code=sha256(HERE.joinpath('end446.py').read_bytes().replace(
            b'\r\n', b'\n')).hexdigest(), control=experiment())
        validate(doc['control'])
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, indent=2)
            f.write('\n')
        print(doc['control']['scores']['total'])
    else:
        doc = json.loads(path.read_bytes())
        require(archives() == doc['archives'])
        validate(doc['control'])
        if sys.argv[1:] == ['--use']:
            require('use' not in doc)
            doc['control_revision'] = doc.pop('code')
            doc['code'] = source_hash()
            doc['use'] = use_control()
            validate_use(doc['use'])
            with path.open('w', encoding='utf8', newline='\n') as f:
                json.dump(doc, f, sort_keys=True, indent=2)
                f.write('\n')
            print(doc['use']['rows'])
        else:
            require(source_hash() == doc['code'])
            if 'use' in doc:
                validate_use(doc['use'])
            print('Archive measures match, control arithmetic checked. Not a new live timing.')
