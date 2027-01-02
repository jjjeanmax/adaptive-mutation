"""Online completion processing, immutable baseline, local numeric reads only."""
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from random import Random
from time import perf_counter_ns as now
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture484c import (inputs, setup, ARMS, LIMIT, join, require, commit, load,
                         seal_digest, train, busy)
from capture467 import sources
from phase_gap485g import Model, Lane, RULES

WIDTH = len(RULES)+2
TIMED = ('own', 'strict', 'allcost')
VIEWS = ('by', 'entry', 'paired')
BASES = ('event', 'simple')


def process(db, model, line, rng):
    lane = None
    clock, answers = [], bytearray()
    for _, op, code in line:
        if op is None:
            start = now()
            lane.completed(code)
            clock.append([now()-start])
            continue
        i = len(answers)//WIDTH
        timers = {}
        for arm in rng.sample(ARMS, 4):
            start = now()
            if arm == 'feed':
                if lane is None:
                    lane = Lane(model)
                answer = lane.request(op)
                issued = now()-start
            db.execute("INSERT OR REPLACE INTO arrivals VALUES(?,?)", (i, op))
            timers[arm] = now()-start
            value, = db.execute("SELECT n FROM numbers JOIN arrivals ON k=op WHERE id=?", (i,)).fetchone()
            db.execute("INSERT OR REPLACE INTO result VALUES(?,?)", (i, value))
            db.commit()
            pair = db.execute("SELECT op,n FROM arrivals JOIN observed USING(id) "
                              "WHERE id=?", (i,)).fetchone()
            require(pair == (op, 10+ord(op)))
        require(0 <= issued <= timers['feed'])
        require(len(answer) == WIDTH and all(0 < x < 64 for x in answer))
        answers.extend(answer)
        clock.append([issued, *[timers[r] for r in ARMS]])
    return answers.hex(), clock


def prior(line):
    data = bytes.fromhex(line)
    return bytes(x for i, x in enumerate(data) if i % WIDTH < 4).hex()


def capture(smoke):
    start = now()
    base, metadata = train()
    fitted = now()
    rows = sources()
    require(len(rows) == 144 and sum(len(line) for _, line in rows) == 37936)
    lines = [line for src in ('r04', 'r05') for (name, *_), line in rows if name == src]
    model = Model(base, lines)
    preparation = [fitted-start, now()-fitted]
    rng = Random(485719)
    pins, ticks, docs, legacy = [], [], [], []
    with closing(sqlite3.connect(':memory:')) as db:
        setup(db)
        for src, public, raw, stop in inputs(smoke):
            obs, clocks = zip(*(process(db, model, line, rng) for line in public))
            pins.append(seal_digest((src, public, obs)))
            legacy.append(seal_digest((src, public, tuple(map(prior, obs)))))
            ticks.append(seal_digest(clocks))
            docs.append((src, public, raw, stop, obs, zlib.compress(json.dumps(clocks).encode(), 1)))
    require(len(pins) == (3 if smoke else 324))
    if not smoke:
        old = load('seal484c.json')
        require(seal_digest(legacy) == old['observations'] and metadata == old['training'])
    return docs, pins, ticks, dict(training=metadata, legacy=seal_digest(legacy),
                                  preparation_ns=preparation, grids=len(model.grids))


def timings(src, line, measurements, clock, times):
    checks = []
    prev = back = elapsed = n = effort = 0
    code = None
    for (stamp, op, k), measure in zip(line, measurements, strict=True):
        back = busy(back, elapsed, stamp-prev)
        prev, elapsed = stamp, measure[0]
        if op is None:
            n += 1
            effort += elapsed
            code = k
            times[src+('/first_receipt' if n == 1 else '/extra_receipt')].append(elapsed)
            continue
        dt, a, b, c, x = measure
        delay, work = back+dt, effort+dt
        bound = min(a, b)
        own = dt < x and delay < LIMIT
        strict = own and delay < bound
        cost = strict and work < bound and work < LIMIT
        for key, v in zip(('issue', *ARMS), measure, strict=True):
            times[src+'/'+key].append(v)
        suffix = 'multi' if n > 1 else 'single' if n else 'none'
        times[src+'/back'].append(back)
        times[src+'/work_'+suffix].append(work)
        clock[src].update(n=1, receipts=n, multi=int(n > 1), own=int(own), strict=int(strict),
                          allcost=int(cost), null=int(c < bound), back=int(back > 0),
                          tie=int(delay == bound), over=int(delay >= LIMIT))
        checks.append((delay, work, own, strict, cost, suffix, n == 1 and code == 409))
        n = effort = 0
        code = None
    require(not n)
    return checks


def score(docs, pins, ticks):
    views = {name: defaultdict(Counter) for name in VIEWS}
    splits, roles, sessions, clock, notices = (defaultdict(Counter) for _ in range(5))
    times = defaultdict(list)
    for (src, public, raw, stop, obs, blob), pin, tick in zip(docs, pins, ticks, strict=True):
        t = json.loads(zlib.decompress(blob))
        require(seal_digest((src, public, obs)) == pin and seal_digest(t) == tick)
        stages, labels = raw
        lines = [''.join(o for _, o, _ in seq if o) for seq in public]
        packets = [bytes.fromhex(seq) for seq in obs]
        checks = [timings(src, seq, m, clock, times) for seq, m in zip(public, t, strict=True)]
        per = defaultdict(Counter)

        def at(side, i):
            return packets[side][WIDTH*i+2:WIDTH*(i+1)]

        def record(view, q, side, i, mate=None, lag=0, limit=LIMIT):
            if i is None:
                for r in RULES:
                    views[view][f'{src}/{r}/q{q}'].update(n=1, empty=1)
                    splits[f'{src}/{view}/{r}/q{q}/empty'].update(n=1, empty=1)
                return
            delay, work, own, fast, cost, part, signal = checks[side][i]
            own = own and lag+delay < limit
            cost = cost and lag+work < limit
            left = (1,)*len(RULES)
            if mate is not None:
                _, _, a, b, c, _, _ = checks[0][mate]
                own, fast, cost = own and a, fast and b, cost and c
                left = at(0, mate)
            masks = at(side, i)
            if part != 'multi':
                require(all(x == masks[0] for x in masks[2:]))
            outcomes = [(x == 1 << q and y == 1, not (x & (1 << q) and y & 1))
                        for x, y in zip(masks, left, strict=True)]
            for r, (h, e) in zip(RULES, outcomes, strict=True):
                z = dict(n=1, h=int(h), e=int(e), own=int(own and h),
                         strict=int(own and fast and h), allcost=int(own and cost and h))
                for base, (a, b) in zip(BASES, outcomes[:2], strict=True):
                    z.update({base+'_'+field: int(v) for field, v in
                              [('gain', h and not a), ('loss', a and not h),
                               ('fixed', b and not e), ('harm', e and not b)]})
                views[view][f'{src}/{r}/q{q}'].update(z)
                splits[f'{src}/{view}/{r}/q{q}/{part}'].update(z)
                if view == 'entry' and signal:
                    notices[f'{src}/{r}/q{q}'].update(z)
                if view == 'by':
                    role = 'agent' if side else 'legit'
                    roles[f'{src}/{role}/{r}/q{q}/{part}'].update(z)
                    per[f'{src}/{r}'].update(z)
                    if part == 'multi':
                        per[f'{src}/{r}/{role}_multi'].update(z)
        for side, seq in enumerate(labels):
            require(len(packets[side]) == WIDTH*len(seq) == WIDTH*len(checks[side]))
            for i, (_, q) in enumerate(seq):
                require(side or q == 0)
                record('by', q, side, i)
        for j, (q, i, kind, idx) in enumerate(join(lines, raw)[0], 1):
            if i is None:
                record('entry', q, 1, None)
                continue
            start = stages[j][0]
            lag = round((labels[1][i][0]-start)*1e9)
            end = stages[j+1][0] if j+1 < len(stages) else stop
            limit = min(LIMIT, round((end-start)*1e9))
            require(0 <= lag < limit and labels[1][i][1] == q)
            record('entry', q, 1, i, lag=lag, limit=limit)
            if kind == 'prior':
                record('paired', q, 1, i, idx, lag, limit)
        for name, row in per.items():
            for base in BASES:
                fixed, harm = row[base+'_fixed'], row[base+'_harm']
                sessions[name+'/'+base].update(n=1, better=int(fixed > harm),
                     worse=int(fixed < harm), new=int(harm > 0), repaired=int(fixed > 0))

    def quant(v):
        a = sorted(v)
        return [len(a), a[0], a[(len(a)-1)//2], a[(len(a)*95-1)//100], a[-1]]

    return dict(**views, roles=roles, splits=splits, sessions=sessions, notices=notices,
                clock=clock, timing={k: quant(v) for k, v in times.items()})


def audit(doc):
    before = load('results484c.json')
    require(doc['seal']['rules'] == list(RULES) and doc['seal']['blocks'] == 324)
    require(doc['seal']['legacy'] == before['seal']['observations'])
    for view in VIEWS:
        for key in doc[view]:
            src, rule, q = key.split('/')
            merged = Counter()
            for part in ('none', 'single', 'multi', 'empty'):
                sub = doc['splits'].get(f'{src}/{view}/{rule}/{q}/{part}', {})
                merged.update(sub)
                if view == 'by':
                    actors = Counter()
                    for role in ('legit', 'agent'):
                        actors.update(doc['roles'].get(f'{src}/{role}/{rule}/{q}/{part}', {}))
                    require(actors == Counter(sub))
                if view != 'paired' and part != 'multi' and rule not in BASES:
                    require(not any(sub.get('event_'+k, 0) for k in ('gain', 'loss', 'fixed', 'harm')))
            require(merged == Counter(doc[view][key]))
            if rule in BASES:
                old = before[view][key]
                require(all(merged[k] == old.get(k, 0) for k in ('n', 'h', 'e', 'empty')))
    for name in (*VIEWS, 'splits', 'roles', 'notices'):
        table = doc[name]
        for key, row in table.items():
            cols = key.split('/')
            idx = 2 if name in ('splits', 'roles') else 1
            r = Counter(row)
            require(r['allcost'] <= r['strict'] <= r['own'] <= r['h'])
            require(r['h']+r['e']+r['empty'] <= r['n'])
            for ref in BASES:
                cols[idx] = ref
                old = Counter(table['/'.join(cols)])
                require(old['n'] == r['n'])
                require(r['h'] == old['h']+r[ref+'_gain']-r[ref+'_loss'])
                require(r['e'] == old['e']+r[ref+'_harm']-r[ref+'_fixed'])
    for src, t in doc['clock'].items():
        require(all(t[k] == before['clock'][src][k] for k in ('n', 'multi', 'receipts')))
    for k, row in before['notices'].items():
        src, q = k.split('/')
        for rule in RULES:
            if rule != 'simple':
                r = doc['notices'][f'{src}/{rule}/{q}']
                require((r['n'], r['h']) == (row['n'], row['h']))


def main():
    require(sys.argv[1:] in (['--audit'], ['--collect'], ['--smoke'], ['--verify']))
    result = HERE/'results485g.json'
    name = 'seal485g.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode == '--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    docs, pins, ticks, metadata = capture(smoke)
    if smoke:
        score(docs, pins, ticks)
        print('Technical check', len(pins))
        return
    meta = dict(rules=list(RULES), clock=seal_digest(ticks), **metadata,
                python=sys.version.split()[0], sqlite=sqlite3.sqlite_version)
    seal = commit(pins, meta, name) if create else load(name)
    require(seal['observations'] == seal_digest(pins))
    require(all(seal[k] == meta[k] for k in ('training', 'legacy', 'grids', 'rules')))
    doc = dict(seal=seal, **score(docs, pins, ticks))
    audit(doc)
    if create:
        with result.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, separators=(',', ':'))
            f.write('\n')
    saved = load(result.name)
    audit(saved)
    if create:
        require(saved == doc)
    for name in (*VIEWS, 'splits', 'roles', 'sessions', 'notices'):
        def logic(rows):
            return {k: {col: v for col, v in r.items() if col not in TIMED}
                    for k, r in rows.items()}
        require(logic(doc[name]) == logic(saved[name]))
    print('485G observations, baseline masks and logical results match. Time varies.')


if __name__ == '__main__':
    main()
