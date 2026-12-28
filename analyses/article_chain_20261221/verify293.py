"""Audit the sealed forecasts, calibration bins and conservative acceptance gates."""
import base64
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import zlib

HERE = Path(__file__).resolve().parent
RECORD = struct.Struct('<11B18I')
UNIT = 10**6


def require(cond):
    if not cond:
        raise ValueError('inconsistent 293 evidence')


def load(name, pin=None):
    raw = (HERE / (name+'.json')).read_bytes().replace(b'\r\n', b'\n')
    require(pin is None or pin == sha256(raw).hexdigest())
    return json.loads(raw)


def calibration(row):
    bins = row['bins']
    for name, result in row['calibration'].items():
        cells = [Counter(bins[name+'/'+str(i)]) for i in range(10)]
        total = sum(cells, Counter())
        n = total['n']
        require(n == bins['count']['common'] == result['n'] and n > 0)
        error = sum(abs(c['correct']*UNIT-c['confidence']) for c in cells)
        require(total['brier']/(n*UNIT*UNIT) == result['brier'])
        require(error/(n*UNIT) == result['ece'])
        require(total['ties'] == result['ties'])
        for i,c in enumerate(cells):
            require(0 <= c['correct'] <= c['n'])
            require(i*UNIT*c['n'] <= 10*c['confidence'] <= (i+1)*UNIT*c['n'])
    return bins['count']['common']


def audit():
    score = load('score293')
    pin = '51ae45603c2e91594740b2dfa3075e38355e881455b94d6dc314f35368e3832e'
    forecast = load('forecasts293', pin)
    require(score['forecast'] == pin and score['measured_delivery'] is None)
    sizes = Counter()
    for key, (text,n,digest) in forecast['records'].items():
        part,idx,mode = key.split('/')
        raw = zlib.decompress(base64.b64decode(text, validate=True))
        require(len(raw) == n*RECORD.size and sha256(raw).hexdigest() == digest)
        for row in RECORD.iter_unpack(raw):
            require(all(0 <= x <= 63 for x in row[:10]) and row[10] <= 2)
            require(part == 'r08b' or row[10] == 2)
            require(all(row[2:5]) and all(row[7:10]))
            require([sum(row[i:i+6]) for i in (11,17,23)] in ([UNIT]*3,[0]*3))
        sizes[part+'/'+mode] += n
    tags, totals = score['conditions'], score['totals']
    require(set(sizes) == set(tags) and len(tags) == 8)
    require(sum(sizes.values()) == forecast['n'] == 458500)
    require(sum(calibration(row) for row in tags.values()) == 357910)
    for name, total in totals.items():
        stats, count = defaultdict(Counter), Counter()
        flags = []
        for tag, row in tags.items():
            obj = row['methods'][name]
            calls = obj['counts']
            full, passed = zip(*(r[name] for r in row['runs']))
            require(calls['runs'] == len(full) and calls['n'] == sizes[tag])
            require(calls['complete'] == sum(full) and calls['passed'] == sum(passed))
            require(all(a >= b for a,b in zip(full,passed)))
            cells = obj['cells']
            require(sum((Counter(cells['q'+str(q)]) for q in range(6)), Counter())
                    == Counter(cells['known']))
            require(cells['known']['n'] + calls['unresolved'] == calls['n'])
            good = all(v[4][0] > 0 and 5*v[0][1] >= 4*v[0][0] and 20*v[2][2] <= v[2][0]
                       for v in obj['limits'])
            require(len(obj['limits']) == 6 and obj['passed'] is good)
            flags.append(good)
            count.update(calls)
            for cell,values in cells.items():
                stats[cell].update(values)
        require(dict(count) == total['counts'] and dict(stats) == total['cells'])
        require(sum(flags) == total['conditions'])
        ctrl = totals['both']
        gates = dict(conditions=sum(flags)>ctrl['conditions'],
                     first=stats['first']['correct']>=ctrl['cells']['first']['correct'],
                     pairs=stats['pairs']['correct']>ctrl['cells']['pairs']['correct'],
                     no_growth=all(max(row['methods'][name]['growth'])<=0 for row in tags.values()))
        require(total['checks'] == gates and total['passed'] == all(gates.values()))
    require(not totals['restored']['passed'])
    result = load('refine293c')
    require(result['forecast'] == pin and result['delivery'] is None)
    for key, items in result['raw'].items():
        for arm, t in items.items():
            require(sum((Counter(t[f'q{i}']) for i in range(6)),Counter()) == Counter(t['all']))
            require(t['all']['lost'] == 0 and t['all']['n'] == 6088)
            require(t['pair_q3']['positive'] == 0 and t['pair_q3']['n'] == 3)
            require(t['all']['excluded'] == items['prior']['all']['excluded']+t['all']['new_exclusions'])
            require(t['positive']['n'] == 400)
        require(items['refined']['pair_q3']['correct'] == 3)
    for key, items in result['routine'].items():
        if key.count('/') != 1:
            continue
        for arm, t in items.items():
            combined = sum((Counter(result['routine'][key+'/'+side][arm])
                            for side in ('first','second')), Counter())
            require(combined == Counter(t) and t['n'] == 4844)
        require(items['retained']['new_exclusions'] == 0)
    require(all(not all(test.values()) for test in result['criteria'].values()))
    alias = load('aliases293d')
    support = load('support293s')
    control_bytes = (HERE/'refine293c.json').read_bytes().replace(b'\r\n', b'\n')
    require(alias['control'] == support['prior'] == sha256(control_bytes).hexdigest())
    require(alias['primary'] == pin and support['delivery'] is None)
    for k,t in alias['matches'].items():
        require(t['n'] == 6088 and t['target'] == 3)
        if '/features/' in k:
            require(t['match'] == 0)
    for k,v in support['raw'].items():
        for arm in ('prior','refined'):
            require(v[arm] == result['raw'][k][arm])
        for method in v.values():
            by_q = sum((Counter(method[f'q{q}']) for q in range(6)), Counter())
            require(by_q == Counter(method['all']) and by_q['n'] == 6088)
            require(sum(method['by_run'].values()) == method['full_runs']['passed'])
            require(method['pair_q3']['possible'] == 0)
        own = v['own_unique']
        require(own == v['own_seen'] and v['joint_unique'] == v['joint_seen'])
        require(own['pair_q3']['correct'] == 3)
        if k.endswith('/ordered'):
            require(own['all']['new_exclusions'] == 0)
        else:
            require(own['all']['new_exclusions'] > 0 and own['full_runs']['passed'] == 0)
    for name, gates in support['criteria'].items():
        require(not all(gates.values()))
        require(all(t[name]['changed'] == 0 for t in support['routine'].values()))
    repeat = load('repeat293t')
    for base,v in repeat['summary'].items():
        blocks = [t for k,t in repeat['conditions'].items() if k.split('/')[0] == base]
        require(len(blocks) == 20)
        for arm,t in v.items():
            require(sum((Counter(b[arm]) for b in blocks), Counter()) == Counter(t))
            require(t['n'] == 13500 and t['lost'] == 0 and t['gained'] == 0)
    require(repeat['summary']['277b']['own_unique']['excluded'] == 4248)
    require(repeat['summary']['287']['prior']['excluded'] == 0)
    require(repeat['summary']['287']['own_unique']['new_exclusions'] == 24)
    require({k:v['own_unique']['new_exclusions'] for k,v in repeat['conditions'].items()
             if v['own_unique']['new_exclusions']} ==
            {f'287/collapsed/{j}':6 for j in (25,100,150,250)})
    edits,changes = load('external293'),load('external293f')
    for key, expected in (('unanimous',2),('all',3)):
        group, levels = edits[key], changes[key]['levels']
        require(group['train'] + group['test'] == group['n'])
        require(group['pairs']['n'] == levels['page']['initial_pairs'])
        require(expected == levels['delta']['disjoint'] == levels['delta']['pages'])
        require(not levels['delta_history']['disjoint'] and not changes[key]['missing'])
        for model in group['estimates'].values():
            require(sum(model['ranking'].values()) == group['test_pairs']['n'])
    print('OK', len(forecast['records']), 'streams,', len(totals), 'methods,',
          sum(sizes.values()), 'positions,', result['schedules'], 'control schedules')


if __name__ == '__main__':
    audit()
