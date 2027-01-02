"""Revoke a local subscription inside the scheduler callback. Numeric RAM fixture."""
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from itertools import product, permutations
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from time import perf_counter_ns as now, sleep
from types import FunctionType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture488c as old
from capture488c import original, MODES, STARTS, N, LIMIT, digest, commit, require, load

ARMS = (*old.ARMS, 'inline')
RULES = ('background', 'forwarded', 'inline')
SEAL, FILE = 'seal489b.json', 'results489b.json'


class Register:
    """Local to the scheduling thread. No application, task or clock inputs."""
    def __init__(self, post):
        self.post = post
        self.active = set()
        self.retired = {}

    def enroll(self, key):
        if key in self.retired:
            raise RuntimeError('retired context reused')
        self.active.add(key)

    def receive(self, event):
        key, what = event
        if what == 'scope':
            self.active.remove(key)
            self.retired[key] = now()
        self.post(event)


class Scheduler(old.Precise):
    def __init__(self, register, timers):
        self.register = register
        super().__init__(register.receive, False, timers)

    def _make(self, loop, coro, *, context=None):
        key = self._key(context)
        if key is not None:
            self.register.enroll(key)
        return super()._make(loop, coro, context=context)


class Handoff(SimpleQueue):
    """Bracket put without inspecting its argument or changing consumer dispatch."""
    def __init__(self):
        super().__init__()
        self.puts = []

    def put(self, value):
        lo = now()
        super().put(value)
        hi = now()
        self.puts.append((lo, hi))


def run(mode, start, x, arm, pool):
    timers, pauses, registers = [], [], []
    handoff = Handoff()
    # The fixture creates the notices queue followed by the results queue.
    queues = iter((SimpleQueue(), handoff))

    def timed_sleep(delay):
        entered = now()
        sleep(delay)
        fired = now()
        n = round(delay*old.NS)
        pauses.append([n, entered, entered+n, fired])

    def create(post):
        require(bool(post) == (arm in ('tracked', 'inline')))
        if arm == 'inline':
            registers.append(Register(post))
            return Scheduler(registers[0], timers)
        return old.Precise(post, arm == 'sham', timers)

    env = dict(original.run.__globals__, Scheduled=create, sleep=timed_sleep,
               SimpleQueue=queues.__next__)
    trial = FunctionType(original.run.__code__, env)
    logic, times = trial(mode, start, x, arm in ('tracked','inline'), pool)
    timers.extend(pauses)
    old.validate(timers, mode, start)
    stamps = ()
    if registers:
        reg, = registers
        require(not reg.active and len(reg.retired) == 2)
        # The neighbour is deliberately released after the background receiver
        # and the reader have returned. Its notification is the second one.
        stamps = tuple(reg.retired.values())
        require(stamps[0] <= times[5]['scope'] <= stamps[1] and times[4] <= stamps[1])
    return logic, times, timers, handoff.puts, stamps


def order(block, mode, when):
    seq = old.order(block, mode, when)
    index = (block//2 + 2*MODES.index(mode) + STARTS.index(when)) % 4
    j = index if block % 2 == 0 else 3-index
    return seq[:j] + ('inline',) + seq[j:]


def capture(smoke):
    rng = Random(48802)
    docs, pins, ticks = [], [], []
    with ThreadPoolExecutor(max_workers=2) as pool:
        for i in range(1 if smoke else N):
            design = list(product(MODES, STARTS))
            rng.shuffle(design)
            for mode, start in design:
                x = rng.randrange(1, 1_000_000)
                seq = order(i, mode, start)
                arms = {a: run(mode, start, x, a, pool) for a in seq}
                logic, clocks, timers, puts, direct = zip(*(arms[a] for a in ARMS), strict=True)
                record = (mode, start, x, seq, logic)
                clock = (clocks, timers, puts, direct)
                docs.append((record, clock))
                pins.append(digest(record))
                ticks.append(digest(clock))
    return docs, pins, ticks


def outcome(stamp, readings, which, puts):
    origin, spans, available, edge, _, _, _ = readings[which]
    lo, hi = max(a for a, _ in spans), max(b for _, b in spans)
    begin, returned = puts[which][-1]
    # Either the return of put or completed observation by the reader is
    # an upper bound on the time at which the entry became retrievable.
    end = min(returned, available)
    ok = hi <= stamp < lo + LIMIT
    own = ok and stamp < edge
    plain, sham = [ok and stamp-origin < c[3]-c[0] for c in readings[:2]]
    out = dict(n=1, early=stamp < lo, uncertain=lo <= stamp < hi, ok=ok,
               late=stamp >= lo+LIMIT, before=own, before_plain=plain, before_sham=sham,
               own_plain=own and plain, own_sham=own and sham, strict=own and plain and sham,
               before_put=ok and stamp < begin, during_put=ok and begin <= stamp < end,
               after_put=ok and end <= stamp, before_get=ok and stamp < available,
               raw_before_put=stamp < begin, raw_during_put=begin <= stamp < end,
               raw_after_put=end <= stamp, early_before_put=stamp < lo and stamp < begin)
    return {k:int(v) for k,v in out.items()}, (stamp-hi, begin-stamp, available-stamp, edge-stamp)


def score(docs, pins, ticks):
    projection, controls, old_ticks = [], [], []
    rows, orders, gains = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    periods = defaultdict(list)
    for i, ((item, clock), pin, tick) in enumerate(zip(docs, pins, ticks, strict=True)):
        require(digest(item) == pin and digest(clock) == tick)
        mode, start, x, seq, logic = item
        times, timers, puts, direct = clock
        require(seq == order(i//16, mode, start))
        require(all(v == logic[0] for v in logic))
        require(direct[:3] == ((), (), ()) and len(direct[3]) == 2)
        prefix = mode+'/'+start
        orders[prefix]['/'.join(seq)] += 1
        row = (mode, start, x, tuple(k for k in seq if k != 'inline'), logic[:3])
        projection.append((row, times[:3], timers[:3]))
        controls.append(digest(row))
        old_ticks.append(digest((times[:3],timers[:3])))
        laps = []
        for k, arm in enumerate(ARMS):
            origin, spans, available, edge, finish, stamps, extra = times[k]
            old.validate(timers[k], mode, start)
            require(len(spans) == len(puts[k]) == (1 if mode == 'single' else 2))
            require(set(stamps) == (set(old.RULES) if k >= 2 else set()))
            require(all(t >= origin for t in stamps.values()))
            require(len(extra) == (mode == 'background') and
                    all(spans[-1][1] < a <= b for a,b in extra))
            for j, ((a,b), (pre,post)) in enumerate(zip(spans, puts[k], strict=True)):
                require(origin <= a <= b <= pre <= post and pre <= available <= edge <= finish)
                if j:
                    require(puts[k][j-1][1] <= a)
            if mode != 'single':
                final = timers[k][1 if mode in ('chain','background') else 0]
                require(spans[0][1] <= final[1] and final[3] <= spans[1][0])
            if start == 'later':
                timer = timers[k][len(old.DELAYS[mode])]
                require(available <= timer[1] <= timer[-1] <= edge)
            for j, (delay, entered, deadline, fired) in enumerate(timers[k]):
                require(entered >= origin)
                kind = 'timer' if j < len(old.DELAYS[mode]) else 'sleep'
                key = f'{arm}/{kind}/{delay//1_000_000}'
                periods[key+'/duration'].append(fired-entered)
                periods[key+'/slack'].append(fired-deadline)
            laps.append(tuple(t-origin for t in (spans[-1][1],puts[k][-1][1],available,edge,finish)))
        for j, label in enumerate(('commit','put_return','get','read','done')):
            for k, arm in enumerate(ARMS):
                periods[f'{prefix}/{label}/{arm}'].append(laps[k][j])
                if k < 3:
                    periods[f'{prefix}/{label}/inline-{arm}'].append(laps[3][j]-laps[k][j])
        result = []
        for rule, k, t in zip(RULES, (2,3,3), (times[2][5]['scope'], times[3][5]['scope'],
                                               direct[3][0]), strict=True):
            require(t >= times[k][0])
            values, gaps = outcome(t, times, k, puts)
            result.append(values)
            key = prefix+'/'+rule
            rows[key].update(values)
            for label, dt in zip(('retire','put_margin','get_margin','read_margin'), gaps, strict=True):
                periods[key+'/'+label].append(dt)
        delay = times[3][5]['scope']-direct[3][0]
        require(delay >= 0)
        periods[prefix+'/thread_delay'].append(delay)
        for rule, base in zip(RULES[:2],result[:2],strict=True):
            for metric in ('ok','before','strict','before_put','before_get'):
                change = result[2][metric]-base[metric]
                gains[prefix+'/'+rule].update({metric+'_gain':int(change>0),metric+'_loss':int(change<0)})
    if len(docs) == N*16:
        require(digest(controls) == load('seal488c.json')['observations'])
    check = old.score(projection, controls, old_ticks)
    return dict(control=check, retire=rows, change=gains, orders=orders,
                ns={k:old.summary(v) for k,v in periods.items()})


def audit(doc, n):
    old.audit(doc['control'], n)
    require(len(doc['orders']) == 16 and len(doc['retire']) == 48 and len(doc['change']) == 32)
    for mode, start in product(MODES, STARTS):
        p = mode+'/'+start
        orders = Counter('/'.join(order(i,mode,start)) for i in range(n))
        require(doc['orders'][p] == orders)
        if n == N:
            for a,b in permutations(ARMS, 2):
                require(sum(k for s,k in orders.items() if s.index(a)<s.index(b)) == n//2)
        for rule in RULES:
            r = doc['retire'][p+'/'+rule]
            require(r['n'] == n == r['early']+r['uncertain']+r['ok']+r['late'])
            require(r['before_put']+r['during_put']+r['after_put'] == r['ok'])
            require(r['raw_before_put'] + r['raw_during_put'] + r['raw_after_put'] == n)
            require(r['before_put'] + r['early_before_put'] <= r['raw_before_put'])
            require(r['during_put'] <= r['raw_during_put'] and r['after_put'] <= r['raw_after_put'])
            require(r['before_put'] <= r['before_get'] <= r['before'] <= r['ok'])
            require(r['early_before_put'] <= r['early'])
            require(r['strict'] <= min(r['own_plain'], r['own_sham']))
            require(r['strict'] >= r['own_plain']+r['own_sham']-r['before'])
            for arm in ARMS[:2]:
                require(r['own_'+arm] <= min(r['before'],r['before_'+arm]) <= r['ok'])
            if rule == 'background':
                original_row = doc['control']['plain']['retire'][p+'/scope']
                require(all(r[k] == original_row[k] for k in ('n','early','uncertain','ok','late','before')))
                require(r['strict'] == doc['control']['triple'][p+'/scope']['strict'])
            if rule != 'inline':
                dif = doc['change'][p+'/'+rule]
                for metric in ('ok','before','strict','before_put','before_get'):
                    require(doc['retire'][p+'/inline'][metric] ==
                            r[metric]+dif[metric+'_gain']-dif[metric+'_loss'])
    timer_counts = Counter()
    for arm, mode, start in product(ARMS, MODES, STARTS):
        for j, delay in enumerate(old.expected(mode, start)):
            kind = 'timer' if j < len(old.DELAYS[mode]) else 'sleep'
            for label in ('slack','duration'):
                timer_counts[f'{arm}/{kind}/{delay//1_000_000}/{label}'] += n
    require(len(doc['ns']) == 16*(5*7+3*4+1) + len(timer_counts))
    for key, (count, *v) in doc['ns'].items():
        require(v == sorted(v))
        if key.startswith(tuple(k+'/' for k in ARMS)):
            require(count == timer_counts[key])
            arm, kind, delay, field = key.split('/')
            require(v[0] >= (int(delay)*1_000_000 if field=='duration' else 0))
            if arm != 'inline':
                require(doc['control']['timer_ns'][key] == [count,*v])
        else:
            require(count == n)
            if key.endswith('/thread_delay'):
                require(v[0] >= 0)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--verify'],['--smoke']))
    action = sys.argv[1]
    if action == '--audit':
        doc = load(FILE)
        require(doc['seal'] == load(SEAL))
        audit(doc, N)
        return
    smoke, create = action == '--smoke', action == '--collect'
    if create:
        require(not (HERE/SEAL).exists() and not (HERE/FILE).exists())
    docs, pins, ticks = capture(smoke)
    seal = {}
    if not smoke:
        meta = dict(arms=list(ARMS), rules=list(RULES), n=N, clock=digest(ticks),
                    resolution=old.TICK, python=sys.version.split()[0])
        seal = commit(pins, meta, SEAL) if create else load(SEAL)
        require(seal['observations'] == digest(pins) and seal['blocks'] == len(docs) == 16*N)
        require(all(meta[k] == seal[k] for k in meta if k != 'clock'))
        require(not create or seal['clock'] == meta['clock'])
    doc = dict(seal=seal, **score(docs,pins,ticks))
    audit(doc, 1 if smoke else N)
    if smoke:
        print('Technical checks passed', len(docs))
        return
    if create:
        with (HERE/FILE).open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    saved = load(FILE)
    audit(saved,N)
    require(saved['seal'] == seal and saved['orders'] == doc['orders'])
    require(not create or saved == doc)
    print('489B assignments, queue intervals, retirement and clocks checked')


if __name__ == '__main__':
    main()
