"""One local, serial, passive replay. No timers run in the scoring command."""
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from statistics import median
from time import get_clock_info, perf_counter_ns as now
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture344 as g
from capture344 import r, m, check
import phase_request_inline_receiver as sink
import phase_request_decision_counter as counter

LIMIT = 250_000_000
RAW = g.ROOT / 'time344.z'
OUT = HERE / 'time344.json'
FULL = (4, 5, 10, 11)
REFERENCE = '5b8ae3663fb02ca3a489a1ccdf628c81b766f3d67dc39bf63efd54f3c2d17442'


def digest(raw):
    return sha256(raw).hexdigest()


def pins():
    check(RAW.parent.resolve(strict=True).drive.upper() == 'G:' and not RAW.is_symlink())
    check(tuple(r.cap.FULL) == FULL and len(r.cap.MODES) == 49)
    check(g.ARMS[1] == 'compatible' and counter.LIMIT == LIMIT)
    return dict(capture=g.pins(), timing={p.name: r.digest(p) for p in (
        HERE / 'PLAN344T.md', Path(__file__), HERE / 'seal344.json',
        HERE / 'verify311tc.py', HERE / 'verify297.py', HERE / 'score138.py',
        HERE / 'score294.py', HERE / 'score267b.py', Path(sink.__file__),
        Path(counter.__file__), g.LAB / 'phase_request_pooled.py')})


class Compatible:
    """Only the compatible column of capture344. Preserve Split and grant checks."""
    disabled = False

    def __init__(self, model):
        self.stream = model.stream()

    def issue(self, event, *, subtype):
        self.call = event[1]
        return self.stream.issue(self.call.method, subtype)

    def finish(self, token, *, authorizations=None, ordinary=None):
        q = self.call
        check(q.token == token and (authorizations is None) != (ordinary is None))
        if ordinary is None:
            decision = r.ingress.reconcile(q, authorizations)
            if decision is None:
                return False
            self.stream.finish(200 if decision[1] else 401, confirmed=m.OPEN)
        else:
            result = ordinary[0]
            check(result.token == token and result.after == q.before)
            self.stream.finish(result.status)
        return True


def measure(frames, model, base):
    model._lookup.cache_clear()
    reader = r.split.Split(lambda: Compatible(model))
    receiver = sink.Receiver(base)
    rows = []
    for pos, (event, op) in enumerate(frames, 1):
        arrival = now()
        ticket = receiver.begin(base + pos, pos, arrival)
        enter = now()
        mask = reader.issue(event, subtype=op)
        issued = now()
        got, begin, done, used = receiver.receive(ticket, mask, issued)
        grants, reply = next(frames)
        close = now()
        ok = reader.finish(event[1].token, authorizations=grants, ordinary=reply)
        end = now()
        check(ok or reader.failed or reader.stop_all)
        check(arrival <= enter <= issued <= got <= begin <= done <= close <= end)
        rows.append((arrival, enter, issued, got, begin, done, close, end, mask, used))
    check(receiver.active is None and sum(receiver.counter.totals) == len(rows))
    return rows, model._lookup.cache_info()[:2]


def capture():
    check(not RAW.exists())
    frozen = pins()
    r.cap.audit.provenance(r.ROOT)
    examples = list(g.c.c.training())
    check(len(examples) == 672 and sum(map(len, examples)) == 167974)
    model = m.Marginal(examples[:144], examples[144:])
    serial, data = 0, []
    for i, record in enumerate(r.cap.a.ARCH.m.source(r.ROOT)):
        if i not in FULL:
            continue
        for mode in r.cap.MODES:
            rows, info = measure(g.inputs(record, i, mode), model, serial)
            data.append((i, mode, rows, info))
            serial += len(rows)
    check(len(data) == 196 and serial == 2311*49 and frozen == pins())
    meta = dict(pins=frozen, version=sys.version.split()[0], clock=vars(get_clock_info('perf_counter')))
    payload = zlib.compress(json.dumps([meta, data], separators=(',', ':')).encode(), 6)
    with RAW.open('xb') as f:
        f.write(payload)
    print(digest(payload))


def stats(values):
    seq = sorted(values)
    return dict(n=len(seq), median=median(seq), p95=seq[(95*len(seq)-1)//100],
                p99=seq[(99*len(seq)-1)//100], maximum=seq[-1])


def times(frames, sink_times):
    previous = -1
    for j, (arrival, enter, issued, got, begin, done, close, end, mask, used) in enumerate(frames):
        check(previous <= arrival <= enter <= issued <= got <= begin <= done <= close <= end)
        previous = end
        check(1 <= mask <= 63 and used == (mask if begin-arrival < LIMIT else 63))
        for name, dt in [('intake', enter-arrival), ('estimate', issued-enter),
                         ('to_issue', issued-arrival), ('handoff', got-issued),
                         ('receiver', done-got), ('write', done-begin),
                         ('to_registration', done-arrival), ('update', end-close)]:
            sink_times[name].append(dt)
        if j == 0:
            sink_times['first_registration'].append(done-arrival)


def schedule(frames, refs, unit, queued):
    free = 0
    for row, item in zip(frames, refs, strict=True):
        at, deadline, back = item[0], item[1], item[9]
        start = max(at, free) if queued else at
        finish = start + (row[5] - row[0])*unit
        free = finish + (row[7] - row[6])*unit
        yield finish, start-at, finish < back, finish < deadline


def count_event(t, mask, used, q, local, back, strict):
    correct = used == 1 << q
    t.update(n=1, correct=mask == 1 << q, excluded=not mask & (1 << q),
             applied_excluded=not used & (1 << q), local=local and correct,
             back=local and correct and back, strict=local and correct and strict)


def gate(six, key):
    return all(t['n'] and 5*t[key] >= 4*t['n'] and
               20*max(t['excluded'], t['applied_excluded']) <= t['n'] for t in six)


def edge(points, deadline, q, rows, offsets, scale):
    flags = set()
    for j, at, back in points:
        dt, wait, before, strict = offsets[j]
        flags.add('request')
        if at < deadline:
            flags.add('opportunity')
            if back > at:
                flags.add('positive')
        if rows[j][9] == 1 << q and rows[j][5]-rows[j][0] < LIMIT:
            flags.add('correct')
            if dt < int(deadline*scale):
                flags.add('from_transition')
                if before:
                    flags.add('by_return')
    return dict(n=1, **{k:int(k in flags) for k in (
        'request', 'opportunity', 'positive', 'correct', 'from_transition', 'by_return')})


def score(pin):
    payload = RAW.read_bytes()
    check(digest(payload) == pin)
    meta, data = json.loads(zlib.decompress(payload))
    check(meta['pins'] == pins())
    reference = g.OUT.read_bytes()
    check(digest(reference) == REFERENCE == json.loads((HERE/'seal344.json').read_bytes())['sha256'])
    base = json.loads(zlib.decompress(reference))
    check(meta['pins']['capture'] == base['pins'])
    check([(i,k) for i,k,*_ in data] == [(i,k) for i in FULL for k in r.cap.MODES])
    local = defaultdict(list)
    cache = Counter()
    for i, mode, frames, (hits, misses) in data:
        expected = bytes.fromhex(base['records'][i][r.cap.MODES.index(mode)])[1::4]
        check(bytes(row[8] for row in frames) == expected)
        times(frames, local)
        cache.update(hits=hits, misses=misses)
    n = len(local['to_registration'])
    check(n == 2311*49)
    from score294 import metadata
    from score135 import UNIT
    import verify311tc as tc
    refs_all = list(metadata(r.ROOT))
    truth = tc.v.reference_views(r.ROOT)
    intervals = {i:tc.spans(record,truth[i])[0]
                 for i,record in enumerate(r.cap.a.ARCH.m.source(r.ROOT)) if i in FULL}
    scale = Decimal(10**9*UNIT)
    physical = Counter()
    for i, spans in intervals.items():
        for _, q, deadline, points in spans:
            for j,at,back in points:
                ref = refs_all[i][0][j]
                check((ref[0],ref[9]) == (int(at*scale),int(back*scale)))
            physical.update(n=1, request=bool(points), opportunity=any(a < deadline for _,a,b in points),
                            positive=any(a < deadline and a < b for _,a,b in points))
    windows, transitions, counts = (defaultdict(Counter) for _ in range(3))
    passes, failed = Counter(), defaultdict(set)
    for i, mode, frames, info in data:
        refs, _, _, labels = refs_all[i]
        for kind in ('immediate','queued'):
            offsets = list(schedule(frames, refs, UNIT, kind=='queued'))
            for j,(finish,wait,back,strict) in enumerate(offsets):
                at, end, received = refs[j][0],refs[j][1],refs[j][9]
                windows[kind].update(n=1, local=frames[j][5]-frames[j][0]<LIMIT,
                        positive=received>at, back=back, positive_strict=end>at, strict=strict,
                        waited=wait>0, by250=finish-at < LIMIT*UNIT)
            for view, phases in labels.items():
                six = [Counter() for q in range(6)]
                for (finish,wait,back,strict), row, q in zip(offsets,frames,phases,strict=True):
                    count_event(six[q],row[8],row[9],q,row[5]-row[0]<LIMIT,back,strict)
                for q, t in enumerate(six):
                    counts[f'{kind}/{view}'].update(t)
                    counts[f'{kind}/{view}/q{q}'].update(t)
                for metric in ('correct','local','back','strict'):
                    name = f'{kind}/{view}/{metric}'
                    passes[name] += int(gate(six,metric))
                    if not gate(six,metric):
                        failed[name].add(mode)
            for _, q, deadline, eligible in intervals[i]:
                for what, points in (('first',eligible[:1]),('any',eligible)):
                    t = edge(points,deadline,q,frames,offsets,scale)
                    transitions[f'{kind}/{what}'].update(t)
                    transitions[f'{kind}/{what}/q{q}'].update(t)
    return dict(timing_sha256=pin, forecast_sha256=REFERENCE, bitwise_matches=n, cache=cache,
                duration_ns={k:stats(v) for k,v in local.items()}, windows=windows,
                requests=counts, physical_transitions=physical, transitions=transitions,
                passed_out_of_196=passes, modes_out_of_49={k:49-len(failed[k]) for k in passes},
                clock=meta['clock'], version=meta['version'])


def tests():
    frames = [(0,1,2,3,4,5,6,8,2,2)]*2
    refs = [(1,6,*([None]*7),6),(4,10,*([None]*7),11)]
    x = list(schedule(frames,refs,1,False))
    y = list(schedule(frames,refs,1,True))
    check(x == [(6,0,False,False),(9,0,True,True)])
    check(y == [(6,0,False,False),(13,4,False,False)])
    check(not edge([(1,4,11)],9,1,frames,x,1)['from_transition'])
    check(edge([(1,4,11)],10,1,frames,x,1)['by_return'])
    check(not edge([],10,1,frames,x,1)['request'])
    check(not edge([(1,4,11)],10,0,frames,x,1)['correct'])
    t = Counter()
    count_event(t,3,3,0,True,True,True)
    check(t['n']==1 and not t['excluded'] and not t['local'])
    check(gate([Counter(n=20,correct=16,excluded=1)]*6,'correct'))


if __name__ == '__main__':
    tests()
    args = sys.argv[1:]
    if args == ['--check']:
        print('checked',pins()['timing']['time344.py'])
    elif args == ['--capture']:
        capture()
    else:
        check(len(args)>=2 and args[0]=='--score' and args[2:] in ([],['--write']))
        out = score(args[1])
        if args[2:]:
            with OUT.open('x',encoding='utf8') as f:
                print(json.dumps(out,indent=2,sort_keys=True),file=f)
        check(out==json.loads(OUT.read_bytes()))
        print('matched',out['bitwise_matches'],digest(OUT.read_bytes()))
