"""Independent 490A aggregate arithmetic. Uses only JSON and the standard library.

No training, evaluator, fixture or raw rows. Matching and time bounds for
individual events cannot be established from these summaries alone.
"""
from argparse import ArgumentParser
from collections import Counter
from itertools import product
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
SPEEDS = ('fast', 'slow')
CASES = ('reset_full', 'reset_gap', 'carry_full', 'carry_gap')
ARMS = ('joint', 'profile', 'direct')
Q = tuple('q'+str(i) for i in range(6))
PARTS = {'first': ('active', 'stopped'), 'op': ('routine', 'preparation', 'incident')}
FIELDS = set('n h e uncertain absent gap own strict early possible match gain loss win lose'.split())


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(test, path):
    if not test:
        raise ValueError(path)


def mask(r, scope, case, where):
    n, h, wrong, miss = r['n'], r['h'], r['e'], r['absent']+r['gap']
    check(set(r) <= FIELDS and all(type(v) is int and v >= 0 for v in r.values()), where)
    check(n == h+wrong+r['uncertain']+miss and r['match'] <= n-r['absent'], where)
    check(not (scope == 'op' and r['absent']) and not (case.endswith('full') and r['gap']), where)
    check(r['strict'] <= r['own'] <= h and r['strict'] <= r['early'] <= min(h, r['match']), where)
    check(r['strict'] <= r['possible'] <= min(r['match'], n-miss) and
          r['possible']-r['strict'] <= wrong+r['uncertain'], where)


def group(rows, scope, case, where):
    j, p, d = rows
    for name, r in zip(ARMS, rows):
        mask(r, scope, case, (where, name))
        check(all(r[v] == j[v] for v in ('n', 'absent', 'gap', 'possible', 'match')), where)
        for ctrl, g, l in ((j, 'gain', 'loss'), (d, 'win', 'lose')):
            # Both masks use one handler timestamp and one prefix control.
            check(0 <= r['strict']-r[g] == ctrl['strict']-r[l] and
                  ctrl['strict']+r[g] <= r['possible'], (where, name, g))
    check(not (j['gain'] or j['loss'] or d['win'] or d['lose']) and
          j['win'] == d['loss'] and j['lose'] == d['gain'], where)
    # A profile choice preserves each singleton and narrows a multivalued mask.
    check(not p['loss'] and p['e'] >= j['e'] and p['h'] >= j['h'] and
          j['uncertain']-p['uncertain'] == p['e']-j['e']+p['h']-j['h'], where)
    check(all(p['gain'] <= p[c]-j[c] <= p['h']-j['h'] for c in ('own', 'early')), where)
    check(p['win'] >= j['win'] and p['lose'] <= j['lose'] and
          p['gain'] == p['win']-j['win']+j['lose']-p['lose'], where)


def cross(data, where):
    full, gap, carry, carry_gap = data
    for x, y in ((full, carry), (gap, carry_gap)):
        check(all(x[c] == y[c] for c in ('n', 'absent', 'gap', 'match', 'possible')), where)
    # At full coverage every position suppressed in the gap arm has a mask.
    check(all(full[c] == gap[c] for c in ('n', 'absent', 'match')) and
          0 <= full['possible']-gap['possible'] <= gap['gap'], where)


def subset(first, all_calls, where):
    # First calls have a tighter deadline from the transition and omit the
    # routine line. No-request transitions have no corresponding call.
    check(first['n']-first['absent'] <= all_calls['n'] and
          all(first[c] <= all_calls[c] for c in FIELDS-{'n', 'absent'}), where)


def inspect(table, where):
    def get(scope, case, name, part='all'):
        return table.get('/'.join((scope, case, name, part)), Counter())

    for scope in PARTS:
        for case in CASES:
            group([get(scope, case, k) for k in ARMS], scope, case, (where, scope, case))
        cross([get(scope, case, 'joint') for case in CASES], (where, scope))
    for case, name in product(CASES, ARMS):
        subset(get('first', case, name), get('op', case, name), (where, case, name))
    return get


def verify(doc):
    seal = load('seal490a')
    check(doc['seal'] == seal and seal['blocks'] == 12 and tuple(seal['cases']) == CASES and
          tuple(seal['arms']) == ARMS and seal['training'] == load('seal489a')['training'], 'seal')
    order = list(product(SPEEDS, range(6)))
    Random(49001).shuffle(order)
    check([(b['mode'], b['level']) for b in doc['blocks']] == order, 'pair order')
    keys = {'/'.join(parts) for parts in product(PARTS, CASES, ARMS, ['all'])}
    base = {k: Counter(r) for k, r in doc['groups'].items()}
    allowed = {'/'.join((s, scope, c, a, part)) for s, scope, c, a in product(SPEEDS, PARTS, CASES, ARMS)
               for part in ('all', *Q, *PARTS[scope])}
    check(base.keys() <= allowed, 'unknown group')
    for b in doc['blocks']:
        table = {k: Counter(r) for k, r in b['counts'].items()}
        check(table.keys() <= keys, 'unknown block row')
        inspect(table, (b['mode'], b['level']))
    for s in SPEEDS:
        selected = [b['counts'] for b in doc['blocks'] if b['mode'] == s]
        table = {k[len(s)+1:]: v for k, v in base.items() if k.startswith(s+'/')}
        get = inspect(table, s)
        for path in keys:
            check(table.get(path, Counter()) ==
                  sum((Counter(row.get(path, {})) for row in selected), Counter()), (s, path))
        for scope in PARTS:
            for tag in (*Q, *PARTS[scope]):
                for case in CASES:
                    group([get(scope, case, k, tag) for k in ARMS], scope, case, (s, scope, case, tag))
                cross([get(scope, c, 'joint', tag) for c in CASES], (s, scope, tag))
        for c, a in product(CASES, ARMS):
            for scope in PARTS:
                for tags in (Q, PARTS[scope]):
                    check(get(scope, c, a) == sum((get(scope, c, a, t) for t in tags), Counter()),
                          (s, scope, c, a, tags))
            check(get('first', c, a, 'q0') == get('first', c, a, 'stopped') and
                  get('op', c, a, 'q0') == get('op', c, a, 'routine')+get('op', c, a, 'preparation'),
                  (s, c, a, 'q0'))
            for tag in Q:
                lane = 'preparation' if tag == 'q0' else tag
                subset(get('first', c, a, tag), get('op', c, a, lane), (s, c, a, tag))
            if c.startswith('carry'):
                check(get('op', c, a, 'routine') == get('op', c.replace('carry', 'reset'), a, 'routine'),
                      (s, c, a, 'single routine assignment'))
    issue, handler = doc['ns']['issue'], doc['ns']['handler']
    n = sum(base[s+'/op/reset_full/joint/all']['n'] for s in SPEEDS)
    # Diagnostic clocks include trailing calls beyond the scoring window.
    check(issue['n'] == handler['n'] >= n > 0 and
          all(0 <= x['median'] <= x['p95'] for x in (issue, handler)) and
          all(issue[k] <= handler[k] for k in ('median', 'p95')), 'clock order')


def mutations(doc):
    for row, col in [(doc['groups']['fast/op/reset_full/profile/all'], 'strict'),
                     (doc['blocks'][0]['counts']['op/carry_gap/direct/all'], 'win')]:
        old = row.get(col)
        row[col] = (old or 0)+1
        try:
            verify(doc)
        except ValueError:
            pass
        else:
            raise RuntimeError('undetected change: '+col)
        finally:
            if old is None:
                del row[col]
            else:
                row[col] = old


def report(doc):
    def total(speeds, scope, case, name, tag):
        return sum((Counter(doc['groups'].get('/'.join((s, scope, case, name, tag)), {}))
                    for s in speeds), Counter())

    print('H — верно без срока, E — исключения, S — строго у службы, P — число доставленных в строгий срок.')
    print('P допускает исправление содержания ответа при тех же часах и привязках. Пропуски не восстановлены.')
    print('Только переходы. Для трёх схем приведены H/E/S/P, затем строгие +/- profile к joint и direct.')
    for c in CASES:
        print(c, 'темп фаза N нет_вызова пропуск | joint profile direct | к_joint к_direct')
        for speed, label in zip(SPEEDS, ('80', '320')):
            for t in (*Q, 'all'):
                show(total, [speed], 'first', c, label, t)
        show(total, SPEEDS, 'first', c, 'оба', 'all')
    print('Все вызовы. Срок от отправки. H/E/S/P и строгие +/- для profile.')
    for c in CASES:
        show(total, SPEEDS, 'op', c, c, 'all')


def show(total, speeds, scope, case, label, tag):
    j, p, d = rows = [total(speeds, scope, case, name, tag) for name in ARMS]
    cells = ['/'.join(str(v[k]) for k in ('h', 'e', 'strict', 'possible')) for v in rows]
    print(label, tag, j['n'], j['absent'], j['gap'], '|', *cells,
          '|', f"+{p['gain']}/-{p['loss']}", f"+{p['win']}/-{p['lose']}")


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--print', action='store_true', dest='details')
    args = parser.parse_args()
    doc = load('results490a')
    verify(doc)
    mutations(doc)
    print('490A: 12 pairs checked. Two in-memory corruptions rejected.')
    if args.details:
        report(doc)


if __name__ == '__main__':
    main()
