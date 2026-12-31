"""Only the preceding observation is degraded on each query, as in 425F.

Replay after three completions per provided lane, with no reset on phase
changes and no use of phase labels for lookup, missingness or eligibility.
No raw events, decisions or identifiers are written out.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from types import MappingProxyType

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from witness425f import collect, training, views
from r08_425b import LANES, ARMS, ARCHIVE, a, c, digest, require, safe, read_archive, reference, operation

MODES = ('missing', 'type', 'code', 'complete')


def visible(history):
    return ((k, v) for k, v in views(history) if k in MODES)


def freeze():
    require(a.BASE.drive.upper() == 'F:')
    groups = collect(training(), visible)
    models = {}
    for mode in MODES:
        table = {}
        for key, counts in groups[mode].items():
            require(sum(counts[:6]) > 0)
            table[key] = max(range(6), key=counts.__getitem__)
        models[mode] = MappingProxyType(table)
    pin = digest({m: sorted((repr(k), q) for k, q in t.items()) for m, t in models.items()})
    return MappingProxyType(models), pin


TABLES = 'ec0d1b21a714c5d4ee61288848507711685f5f704eacaa314477ba5f788f6e47'
COMPARE = (('type', 'code'), ('type', 'missing'), ('code', 'missing'),
           ('missing', 'complete'), ('type', 'complete'), ('code', 'complete'))


def predict(models, rows):
    predictions = []
    for rec in rows:
        histories = {name: [] for name in LANES}
        line = []
        for x in rec['q']:
            past = histories[x[3]]
            op = operation(x[1])
            decision = None
            if len(past) >= 3:
                # The table key is independent of the current status.
                projection = dict(visible(past))
                decision = tuple(models[k].get((projection[k], op)) for k in MODES)
            line.append(decision)
            require(type(x[6]) is int and x[6]//100 == x[2])
            past.append((op, x[6]))
        predictions.append(line)
    return predictions


def add(row, answers, q):
    row['n'] += 1
    val = {}
    for mode, answer in zip(MODES, answers, strict=True):
        hit = answer == q
        error = answer is not None and not hit
        row[mode+'_hit'] += hit
        row[mode+'_excluded'] += error
        row[mode+'_unknown'] += answer is None
        val[mode] = hit, error
    for new, old in COMPARE:
        pair = new+'_vs_'+old+'/'
        h, e = val[new]
        h0, e0 = val[old]
        row[pair+'gained'] += h and not h0
        row[pair+'lost'] += h0 and not h
        row[pair+'new_excl'] += e and not e0
        row[pair+'saved_excl'] += e0 and not e


def check(row):
    for mode in MODES:
        require(sum(row[mode+'_'+k] for k in ('hit', 'excluded', 'unknown')) == row['n'])
    for new, old in COMPARE:
        pair = new+'_vs_'+old+'/'
        require(row[new+'_hit']-row[old+'_hit'] == row[pair+'gained']-row[pair+'lost'])
        require(row[new+'_excluded']-row[old+'_excluded'] ==
                row[pair+'new_excl']-row[pair+'saved_excl'])


def summarize(rows, predictions):
    groups = {k: defaultdict(Counter) for k in ARMS}
    early = Counter()
    for rec, line in zip(rows, predictions, strict=True):
        prev = {}
        for x, decisions, facts in zip(rec['q'], line, reference(rec), strict=True):
            lane, tied, _, equal_clock, mismatch = facts
            now = {arm: x[pos] for arm, pos in ARMS.items()}
            previous = prev.get(lane)
            prev[lane] = now
            if decisions is None:
                early['n'] += 1
                for arm, q in now.items():
                    early[arm+'_switch'] += previous is not None and previous[arm] != q
                continue
            require(previous is not None)
            agree = not mismatch and previous['time'] == previous['order']
            for arm, q in now.items():
                state = 'switch' if q != previous[arm] else 'stable'
                label = 'different' if mismatch else 'same'
                tags = ['all', state, label, 'tied' if tied else 'not_tied',
                        state+'_'+label, f'q{q}', f'{state}_q{q}',
                        'routine' if lane == 'legit' else 'participant']
                if agree:
                    tags.extend(('agreed_edge', 'agreed_'+state, f'agreed_{state}_q{q}'))
                if equal_clock:
                    tags.append('equal_clock_'+lane)
                for tag in tags:
                    add(groups[arm][tag], decisions, q)
    old = json.loads(safe(HERE/'results_r08_425b.json').read_bytes())
    require(old['source_sha256'] == ARCHIVE)
    for arm, tab in groups.items():
        require(tab['all']['n'] + early['n'] == old['groups'][arm]['all']['n'])
        require(tab['switch']['n'] + early[arm+'_switch'] == old['groups'][arm]['switch']['n'])
        for row in tab.values():
            check(row)
        for k, l in (('stable', 'switch'), ('routine', 'participant'),
                     ('tied', 'not_tied'), ('same', 'different')):
            require(tab[k]+tab[l] == tab['all'])
        for scope in ('', 'stable_', 'switch_'):
            require(sum((tab.get(scope+f'q{q}', Counter()) for q in range(6)), Counter()) ==
                    tab[scope[:-1] if scope else 'all'])
    for k in ('same', 'routine', 'agreed_stable', 'agreed_switch'):
        require(groups['time'][k] == groups['order'][k])
    return dict(groups=groups, skipped=early)


def run():
    tables, pin = freeze()
    require(pin == TABLES)
    rows = read_archive()
    predictions = predict(tables, rows)
    fingerprint = digest(predictions)
    stats = summarize(rows, predictions)
    require(fingerprint == digest(predictions))
    stats.update(source_sha256=ARCHIVE, tables_sha256=pin, forecasts_sha256=fingerprint,
                 records=len(rows), modes=MODES, keys={k: len(v) for k, v in tables.items()})
    c.verify_or_write('results_r08_426b.json', stats)
    print('Skipped', dict(stats['skipped']))
    for arm, table in stats['groups'].items():
        for k in ('all', 'switch', 'stable', 'routine', 'same', 'different',
                  'agreed_switch', 'agreed_stable', 'q0', 'switch_q0', 'switch_q3'):
            x = table[k]
            print(arm, k, x['n'], [(x[m+'_hit'], x[m+'_excluded']) for m in MODES])


if __name__ == '__main__':
    run()
