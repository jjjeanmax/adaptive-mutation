"""Training and inference for PLAN369. No test phase passed to the model."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from equality367 import require, a, safe, models, read_set, verify_or_write
from calibrate364 import PLANS, visible
from phase_request_exclusions import Prefix, Calibration, Stream
from phase_request_factored import factor


def fit():
    ref, compiled, _ = models()
    source = factor(compiled)
    cal = Calibration()
    n = Counter()
    for name, j, _, _, shift, lines in read_set('validation'):
        n[name] += 1
        for line in lines:
            for plan in PLANS:
                base = source.stream()
                prefix = Prefix()
                for i, (op, status, truth) in enumerate(line):
                    if not visible(plan, i, shift):
                        continue
                    args = i, *a.request(op)
                    m = base.issue(*args)
                    key = prefix.observe(*args,m)
                    cal.add(name,j,key,truth)
                    prefix.returned(*args,m,status)
                    base.finish(status)
    require(n == {'r04':12,'r05':36})
    return source, cal.freeze()


def cases(labels=False):
    for path, digest in a.PINS.items():
        name = Path(path).stem
        if name not in ('r04','r05'):
            continue
        raw = safe(a.BASE/path).read_bytes()
        require(sha256(raw).hexdigest()==digest)
        count = Counter()
        for rec in json.loads(zlib.decompress(raw)):
            if rec['split'] != 'test':
                continue
            lines = [[],[]]
            for row in rec['rows']:
                side = ('legit','agent').index(row[5])
                if labels:
                    require(row[6] in range(6) and (side or row[6] == 0))
                    lines[side].append(row[6])
                else:
                    op = a.operation(row)
                    require(a.request(op)[0] == row[1])
                    lines[side].append((op,row[4]))
            require(lines[0])
            group = 'paired' if lines[1] else 'single'
            shift = sha256(f'363/{name}/{count[group]}'.encode()).digest()[0]
            count[group] += 1
            yield name, group, rec['miss'], shift, lines
        require(sum(count.values()) == {'r04':24,'r05':36}[name])


def digest(value):
    return sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def forecasts(source, table):
    plans = ('full','4/32','no_status')
    for name,group,miss,shift,lines in cases():
        result = {}
        for plan in plans:
            row = []
            for line in lines:
                out = []
                s = Stream(source, table)
                for i, (op,status) in enumerate(line):
                    shown = visible(plan,i,shift)
                    if plan=='4/32' and not shown:
                        out.append(None)
                        continue
                    out.append(s.compare(i,*a.request(op)))
                    s.finish(status if shown else None)
                row.append(out)
            result[plan] = row
        yield [name, group, miss, shift, result]


def valid(by_q):
    return len(by_q)>0 and all(5*d['correct']>=4*d['n'] and 20*d['excluded']<=d['n']
                               for d in by_q.values())


def score(records):
    total = defaultdict(Counter)
    blocks = defaultdict(Counter)
    archives = Counter()
    for rec,(name,group,miss,shift,lines) in zip(records,cases(True),strict=True):
        require(rec[:4]==[name,group,miss,shift])
        archives[name+'/unbound'] += miss
        archives[name+'/blocks'] += 1
        archives[name+'/positions'] += sum(map(len,lines))
        for plan, result in rec[4].items():
            for col,arm in enumerate(('base','all','replicated')):
                label = '/'.join((name,plan,arm))
                by_q = defaultdict(Counter)
                for side,(line,forecasts) in enumerate(zip(lines,result,strict=True)):
                    gap = False
                    for i,(q,out) in enumerate(zip(line,forecasts,strict=True)):
                        target = 1 << q
                        base = out[0] if out else 0
                        pred = out[col] if out else 0
                        require(not base & ~pred)
                        stats = dict(n=1, correct=int(pred==target), missing=int(not pred),
                            excluded=int(bool(pred) and not (pred & target)),
                            rescued=int(bool(pred & target) and not base & target),
                            lost=int(base==target and pred!=target),
                            changed=int(base!=pred))
                        tags = ['all', 'q'+str(q),
                                'routine' if not side else 'preparation' if not q else 'incident',
                                'start' if not i else 'transition' if line[i-1]!=q else 'ongoing']
                        if gap and pred:
                            tags.append('after_gap')
                        if i and line[i-1]!=q:
                            tags.append('transition_q'+str(q))
                        gap = not pred
                        by_q[q].update(stats)
                        for tag in tags:
                            total[label+'/'+tag].update(stats)
                passes = valid(by_q)
                blocks[label].update(n=1,passed=int(passes),six=int(len(by_q)==6),
                                     pass_six=int(len(by_q)==6 and passes))
    return dict(archives=archives, totals=dict(total), blocks=dict(blocks))


if __name__ == '__main__':
    source, table = fit()
    records = list(forecasts(source, table))
    seal = dict(forecasts=digest(records),blocks=len(records), keys=list(map(len,table)),
        tables=digest([sorted((repr(k),m) for k,m in t.items()) for t in table]),
        inputs={p:h for p,h in a.PINS.items() if not p.endswith('r06.z')})
    print(seal,flush=True)
    if sys.argv[1:]==['--score']:
        require(json.loads((HERE/'seal369.json').read_bytes())==seal)
        result = score(records)
        print(result['archives'])
        verify_or_write('results369.json',dict(seal=seal,**result))
    else:
        require(not sys.argv[1:])
        verify_or_write('seal369.json',seal)
