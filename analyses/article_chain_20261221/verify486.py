"""Independent frozen-summary checks only. No raw cases, timers or estimator imports.

Run python -I -B verify486.py. Margins cannot certify individual forecasts,
the chronology of each race, or transfer to a different source.
"""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PINS = {
    '485c': '41f99c57553b33d7b5e29ce94090e9d1e374edf1d034efc0829ab0f0c6264ee6',
    '486a': '71857ac1403056095542f5984cb032e874336d4fa9d9f879d7af2f45f1d79a84',
    '486b': 'b3158fb391b58090949e27303f80f25aab13c3f7cdda86d8aa4d6c9c9e647164',
    '486d': '5ca8e7d601a26069b23e95642745e2cf164a899dd9556d17890a362c442aef3f',
    '486e': '41d2d5797da1d20d31878cc34c937638dc8a242dc07810bcfb8e6da13b0af67e',
}
# Records, six-phase records, requests, primary losses, both lost, hidden transitions.
DESIGN = {'r04': (24, 4, 9425, 1173, 294, 9), 'r05': (36, 6, 24355, 3057, 764, 54),
          'r06': (216, 36, 168686, 21090, 5275, 311)}
Q = tuple('q'+str(i) for i in range(6))
SPLIT = ('split', 'shared_split')


def check(ok, where):
    if not ok:
        raise ValueError(where)


def read(name):
    load = lambda tag: json.loads((HERE/(tag+name+'.json')).read_bytes())
    doc = load('results')
    raw = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
    check(sha256(raw).hexdigest() == PINS[name] and doc['seal'] == load('seal'), name)
    return doc


def counts(row):
    return all(type(x) is int and x >= 0 for x in row.values())


def same(row, base, cols='n h e missing'):
    return all(row[k] == base[k] for k in cols.split())


def partitions(rows):
    for whole, parts in [('all', Q), ('all', ('visible', 'hidden')),
                         ('all', ('start', 'transition', 'ongoing')),
                         ('all', ('routine', 'preparation', 'incident')),
                         ('q0', ('routine', 'preparation')),
                         ('transition', ('visible_transition', 'hidden_transition')),
                         ('transition', tuple('transition_'+q for q in Q))]:
        for col, n in rows[whole].items():
            check(sum(rows.get(g, {}).get(col, 0) for g in parts) == n, (whole, parts, col))


def archives(old, a, e):
    check(old['seal']['training'] == a['seal']['training'] == e['seal']['training']['base'], 'fit')
    for doc in (a, e):
        wide = doc is e
        arms = SPLIT if wide else ('full', 'primary', 'merged', 'split', 'shared_merged', 'shared_split')
        rules = ('joint', 'union', 'pooled', 'separate', 'common', 'replicated') if wide else (
            'legacy', 'joint', 'simple')
        check(doc['seal']['blocks'] == 276 and doc['seal']['keys'] ==
              [x+'/'+y for x, y in product(arms, rules)], 'design')
        for src, arm, rule in product(DESIGN, arms, rules):
            size, six, n, hidden, both, trans = DESIGN[src]
            key = '/'.join((src, arm, rule))
            rows = {k[len(key)+1:]: v for k, v in doc['totals'].items() if k.startswith(key+'/')}
            b = doc['blocks'][key]
            check(counts(b) and b['n'] == size and b['six'] == six and
                  b['pass_six'] <= b['possible_six'] <= six and
                  0 <= b['passed']-b['pass_six'] <= b['possible']-b['possible_six'] <= size-six, key)
            check(rows['all']['n'] == n and rows['hidden']['n'] == hidden and
                  rows['joint_loss']['n'] == both and rows['hidden_transition']['n'] == trans, key)
            missing = hidden if arm == 'primary' else both if arm.startswith('shared') else 0
            check(rows['all']['missing'] == rows['hidden']['missing'] == missing, key)
            partitions(rows)
            if wide:
                delivered, h = rows['delivered'], rows['hidden']
                check(delivered == dict(h, n=h['n']-missing, missing=0), key)
                check(rows['all']['changed'] == delivered['changed'], key)
            if not wide and arm in ('full', 'primary', 'merged') and rule != 'simple':
                prev = dict(full='full', primary='4/32', merged='no_status')[arm]
                path = '/'.join((src, prev, rule))
                check(same(b, old['blocks'][path], 'n passed six pass_six'), key)
                for k, v in old['totals'].items():
                    if k.startswith(path+'/'):
                        check(same(rows[k[len(path)+1:]], v), k)
            refs = [('', arm+'/joint')] if wide else [
                ('', 'primary/'+rule), ('direct_', arm+'/simple'), ('oracle_', 'merged/'+rule)]
            for p, ref in refs:
                target = src+'/'+ref
                old_b = a['blocks'][target]
                gained, lost = b[p+'gained'], b[p+'lost']
                check(b['passed']-gained == old_b['passed']-lost >= 0 and
                      gained+old_b['passed'] <= size and -lost <= b['pass_six']-old_b['pass_six'] <= gained, key)
                for part, r in rows.items():
                    if part == 'delivered':
                        continue
                    base = a['totals'][target+'/'+part]
                    check(counts(r) and r['h']+r['e']+r['missing'] <= r['n'] == base['n'], key)
                    changed, loss, fixed = (r[p+x] for x in ('changed', 'loss', 'fixed'))
                    gain, harm, dropped = (0, 0, 0) if wide else (
                        r[p+x] for x in ('gain', 'harm', 'dropped'))
                    check(r['h']-gain == base['h']-loss >= 0 and
                          r['e']-harm == base['e']-fixed-dropped >= 0 and
                          max(gain+loss, harm+fixed+dropped) <= changed <= r['n'] and
                          dropped <= r['missing'], (key, part, p))
                    if wide:
                        one = r['n']-r['missing']-r['ambiguous']
                        check(base['missing'] == r['missing'] and loss+fixed <= changed <= r['ambiguous']
                              and r['h'] <= one <= r['h']+r['e'] and
                              one+2*r['ambiguous']+4*r['all_six'] <= r['sizes'] <=
                              one+5*r['ambiguous']+r['all_six'], (key, part))
                        check(rule != 'joint' or changed == 0, key)
            if not wide and arm in SPLIT:
                merged = src+'/'+arm.replace('split', 'merged')+'/'+rule+'/hidden'
                check(same(rows['hidden'], a['totals'][merged]) and not rows['visible']['changed']
                      and rows['all']['harm'] == rows['hidden']['e'] and not rows['all']['fixed'], key)


def races(b, d):
    modes = ('pause', 'child', 'cancel', 'queued', 'hidden')
    readers = ('near', 'later')
    os = ('root', 'job', 'receipt', 'joint', 'handles')
    for doc in (b, d):
        extra = doc is d
        rules = os+('commit',) if extra else os
        orders = ('notice_first', 'result_first') if extra else ('',)
        count = 12//len(orders)
        seal = doc['seal']
        check(seal['blocks'] == 120 and tuple(seal['rules']) == rules and
              len(doc['observed'])*count == 120, 'race design')
        for mode, reader, order in product(modes, readers, orders):
            path = mode+'/'+reader+('/'+order if extra else '')
            row = doc['observed'][path]
            check(counts(row) and row['n'] == row['read'] == row['retained'] == count and
                  row['cancel'] == count*(mode == 'cancel') and
                  row['writes']+row['cancel'] == count*(3+(mode == 'hidden')), path)
            if extra:
                check([row[k] for k in ('blocked', 'duplicate', 'foreign')] ==
                      [count*m for m in (3, 9, 24)], path)
                for k in ('joint', 'handles'):
                    common, gain, loss, miss = [row.get(k+'_'+x, 0)
                                                 for x in ('both', 'gain', 'loss', 'neither')]
                    check(common+gain+loss+miss == count and
                          common+gain == doc['retire'][path+'/commit']['before'] and
                          common+loss == doc['retire'][path+'/'+k]['before'], path)
            for k in rules:
                key = path+'/'+k
                r = doc['retire'][key]
                n, lo, med, p95, hi = doc['ns'][key]
                check(counts(r) and count == n == r['n'] == r['ok']+r['late']+r['uncertain']+r['early']
                      and r['before']+r['after'] == r['ok'] and r['before_release'] <= r['early']
                      and lo <= med <= p95 == hi, key)
                check((not r['early'] or lo < 0) and (not r['ok'] or hi >= 0), key)
                if k in ('joint', 'handles', 'commit'):
                    check(r['early'] == count*(mode == 'hidden') and
                          r['ok'] == count*(mode != 'hidden'), key)
                if k == 'commit' and mode != 'hidden':
                    _, low, _, _, high = doc['ns'][path+'/lead']
                    check((low > 0) == (r['before'] == count) and
                          (high > 0) == (r['before'] > 0), key)
    for group, row in b['observed'].items():
        check(same(row, sum((Counter(v) for k, v in d['observed'].items()
                             if k.startswith(group+'/')), Counter()), 'n writes cancel read retained'), group)
        for k in os:
            pair = [v for path, v in d['retire'].items()
                    if path.startswith(group+'/') and path.endswith('/'+k)]
            check(sum(map(Counter, pair), Counter()) == Counter(b['retire'][group+'/'+k]), (group, k))


def reject(row, col, verify):
    row[col] += 1
    try:
        verify()
    except ValueError:
        return
    finally:
        row[col] -= 1
    raise RuntimeError('undetected mutation: '+col)


def main():
    old, a, b, d, e = map(read, PINS)
    archives(old, a, e)
    races(b, d)
    reject(a['totals']['r06/split/joint/hidden'], 'harm', lambda: archives(old, a, e))
    reject(d['observed']['cancel/near/result_first'], 'joint_gain', lambda: races(b, d))
    for arm, rule in product(SPLIT, ('joint', 'union', 'replicated')):
        def table(section):
            return sum((Counter(e['totals']['/'.join((src, arm, rule, section))])
                        for src in DESIGN), Counter())
        r = table('delivered')
        print(arm, rule, 'delivered/E/fixed/H lost/full E:',
              r['n'], r['e'], r['fixed'], r['loss'], table('all')['e'])
    for order in d['seal']['orders']:
        before = sum(r['before'] for p, r in d['retire'].items()
                     if not p.startswith('hidden/') and p.endswith('/near/'+order+'/commit'))
        print(order, 'commit before near read:', before, '/24')
    print('486A/B/D/E summaries agree. Two in-memory mutations detected.')


if __name__ == '__main__':
    main()
