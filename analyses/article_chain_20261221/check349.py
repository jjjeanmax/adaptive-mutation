"""Audit timing and class counts without importing either phase estimator."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import trial341m as source

ROOT = Path('G:/dissertation/Lab02/series349')
OUT = HERE/'check349.json'
BUDGETS = (0, 5, 10, 25, 50, 100, 250)


def read(path):
    return json.loads((HERE/path).read_bytes())


def rows(seal, name):
    buf = (ROOT/name).read_bytes()
    assert sha256(buf).hexdigest() == seal['files'][name]
    items = json.loads(zlib.decompress(buf))['rows']
    assert len(items) == 80
    return {(i,mode,k): line for i,mode,lines in items for k,line in enumerate(lines)}


def audit(plans, tag, sub):
    seal = read('seal349'+tag+'.json')
    scores = read('results349'+tag+'.json')
    client = rows(seal, 'client'+sub+'.z')
    server = rows(seal, 'worker'+sub+'.z')
    assert set(client) == set(server) and len(server) == 160
    patterns = defaultdict(Counter)
    details = defaultdict(Counter)
    gates = defaultdict(Counter)
    forecast = bytearray()
    for key in sorted(client):
        i, mode, k = key
        prev, release = -1, 0
        for n, (c, w, ctrl, baseline, ref) in enumerate(zip(
                client[key], server[key], client[i,'control',k],
                server[i,'control',k], plans[i][k], strict=True)):
            op, status, label = ref
            assert c[0] == w[0] == ctrl[0] == baseline[0] == n
            assert c[7] == status == w[6] and w[5] == c[8] == baseline[5]
            assert release <= c[1] <= w[1] <= w[2] <= w[3] <= w[4] <= c[6] <= c[9]
            release = c[9]
            if mode == 'control':
                continue
            assert c[1] <= c[2] <= c[3] <= c[5] <= c[6]
            forecast.append(c[4])
            expected = 2 ** label
            correct = c[4] == expected
            dropped = (c[4] & expected) == 0
            strict = min(w[3]-c[1], baseline[3]-ctrl[1], 250000001) - (c[5]-c[1])
            early = w[3] > c[5] and c[5] - c[1] <= 250000000
            for name in ['all'] + (['initial'] if prev != label else []):
                if mode == 'compiled' and name == 'initial':
                    patterns[('start/' if n == 0 else 'change/')+op][str(label)] += 1
                for q in ('all','q'+str(label)):
                    group = mode+'/'+name+'/'+q
                    details[group].update(n=1, correct=correct, excluded=dropped,
                                          timely=early and correct, ahead=correct and strict>0,
                                          valid_at_arrival=correct and c[5]<w[1],
                                          valid_after_check=correct and w[2]<c[5]<w[3])
                row = gates[mode,name,i,label]
                row.update(n=1, excluded=dropped)
                for us in BUDGETS:
                    good = correct and strict > 1000*us
                    row[us] += good
                    details[mode+'/'+name+'/all']['budget_'+str(us)] += good
            prev = label
    counts, weak = defaultdict(Counter), defaultdict(list)
    for (mode, name, i, q), rec in gates.items():
        key = mode+'/'+name
        for us in BUDGETS:
            if rec[us]/rec['n'] < .8 or rec['excluded']/rec['n'] > .05:
                weak[key,us,i].append(q)
                if us == 0:
                    counts[key]['failed_q'+str(q)] += 1
    for key in sorted(scores['gates']):
        rec = counts[key]
        for us in BUDGETS:
            rec['passed_'+str(us)] = sum(not weak[key,us,i] for i in range(16))
        assert rec['passed_0'] == scores['gates'][key]['ahead']
    for group, rec in details.items():
        for field in ('n','excluded','correct','timely','ahead'):
            assert rec[field] == scores['summary'][group][field]
    return dict(masks=sha256(forecast).hexdigest(), checked=len(forecast),
                first=patterns, scores=details, blocks=counts)


if __name__ == '__main__':
    if not __debug__ or sys.argv[1:] not in ([], ['--write']):
        raise RuntimeError('use normal assertions')
    data = [tuple(x[0] for x in lines) for family,lines in
            source.scenario('lab02-349-queue-1','plan') if family.startswith('nine/')][:16]
    checks = [audit(data, *tag) for tag in (('',''), ('c','B'))]
    assert checks[0]['masks'] == checks[1]['masks']
    raw = (json.dumps(checks,indent=2,sort_keys=True)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    assert raw == OUT.read_bytes()
    print(sha256(raw).hexdigest())
