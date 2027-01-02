"""Audit only saved aggregate JSON. Imports neither predictors nor captures.

485C joint anchors the prediction margins. 486A simple and the *reverse*
joint-vs-simple margins anchor direct, including R06. These are replay checks
on known archives, not evidence of timing, independent labels or transfer.
"""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
SOURCES = {'r04': (24, 4, 9425, 1173), 'r05': (36, 6, 24355, 3057),
           'r06': (216, 36, 168686, 21090)}
PLANS = {'full': 'full', '4/32': 'primary', 'no_status': 'merged'}
METHODS = ('base', 'mixed', 'local', 'profile', 'direct')
MARGIN = 'n h e missing'.split()
MOVES = 'gain loss harm fixed changed'.split()
COLUMNS = MARGIN+MOVES
BLOCK = 'n six passed pass_six possible possible_six'.split()
PHASES = tuple('q'+str(i) for i in range(6))
PINS = {'485c': '41f99c57553b33d7b5e29ce94090e9d1e374edf1d034efc0829ab0f0c6264ee6',
        '486a': '71857ac1403056095542f5984cb032e874336d4fa9d9f879d7af2f45f1d79a84'}


def check(condition, where):
    if not condition:
        raise ValueError(where)


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def reference(name):
    doc = load('results'+name)
    blob = json.dumps(doc, sort_keys=True, separators=(',', ':')).encode()
    check(sha256(blob).hexdigest() == PINS[name] and doc['seal'] == load('seal'+name), name)
    return doc


def counts(r, fields, path):
    check(set(r) == set(fields) and all(type(x) is int and x >= 0 for x in r.values()), path)


def same(r, s, fields):
    return all(r[k] == s[k] for k in fields)


def block(r, ref, simple, reverse, name, key):
    counts(r, BLOCK+['gain', 'loss'], key)
    check(same(r, ref, ('n', 'six', 'possible', 'possible_six')), key)
    check(r['passed']-r['gain'] == ref['passed']-r['loss'] >= 0 and
          ref['passed']+r['gain'] <= r['possible'] <= r['n'], key)
    # The corresponding inequalities must also hold on the complement of six.
    check(r['pass_six'] <= r['possible_six'] <= r['six'] and
          0 <= r['passed']-r['pass_six'] <= r['possible']-r['possible_six'] <= r['n']-r['six']
          and -r['loss'] <= r['pass_six']-ref['pass_six'] <= r['gain'], key)
    if name == 'base':
        check(same(r, ref, BLOCK) and r['gain'] == r['loss'] == 0, key)
    if name == 'direct':
        check(same(r, simple, BLOCK) and r['gain'] == reverse['direct_lost'] and
              r['loss'] == reverse['direct_gained'], key)


def margin(r, ref, simple, reverse, name, key):
    counts(r, COLUMNS, key)
    check(same(r, ref, ('n', 'missing')) and r['h']+r['e'] <= r['n']-r['missing'], key)
    check(r['h']-r['gain'] == ref['h']-r['loss'] >= 0 and
          r['e']-r['harm'] == ref['e']-r['fixed'] >= 0 and
          max(r['gain']+r['loss'], r['harm']+r['fixed']) <= r['changed'] <=
          r['n']-r['missing'], key)
    if name == 'direct':
        check(same(r, simple, MARGIN) and not reverse['direct_dropped'], key)
        for k, inv in zip(MOVES, ('loss', 'gain', 'fixed', 'harm', 'changed')):
            check(r[k] == reverse['direct_'+inv], (key, k))
    else:
        # Only non-singletons may be narrowed. A prior exclusion can stay wrong.
        check(r['loss'] == r['fixed'] == 0 and r['gain']+r['harm'] <=
              r['changed'] <= r['n']-r['missing']-ref['h'], key)
        check(r['gain']+r['harm'] <= ref['n']-ref['missing']-ref['h']-ref['e']
              and r['changed']-r['gain']-r['harm'] <= ref['e'], key)
    if name == 'base':
        check(r['changed'] == 0 and same(r, ref, MARGIN), key)


def splits(rows, path):
    for whole, tags in [('all', PHASES), ('all', ('routine', 'preparation', 'incident')),
                        ('all', ('start', 'ongoing', 'transition')),
                        ('q0', ('routine', 'preparation')), ('incident', PHASES[1:]),
                        ('transition', tuple('transition_'+q for q in PHASES))]:
        for col in COLUMNS:
            check(rows[whole][col] == sum(rows.get(t, {}).get(col, 0) for t in tags), (path, whole, col))
    for q in PHASES:
        check(all(rows.get('transition_'+q, {}).get(c, 0) <= rows[q][c] for c in COLUMNS), (path, q))
    check(not rows.get('after_gap', {}).get('missing', 0), path)


def verify(d, c, a):
    expected_rows, expected_blocks = set(), set()
    for src, plan in product(SOURCES, PLANS):
        n, six, size, missing = SOURCES[src]
        prefix = src+'/'+plan+'/'
        base = prefix+'joint'
        anchor = src+'/'+PLANS[plan]+'/'
        ref = c['blocks'][base]
        direct = a['blocks'][anchor+'simple']
        joint = a['blocks'][anchor+'joint']
        check((ref['n'], ref['six']) == (n, six) and same(ref, joint, BLOCK), base)
        tags = {k.split('/')[-1] for k in c['totals'] if k.startswith(base+'/')}
        views = {}
        for name in METHODS:
            key = prefix+name
            expected_blocks.add(key)
            b = d['blocks'][key]
            block(b, ref, direct, joint, name, key)
            rows = {}
            for tag in tags:
                path = key+'/'+tag
                expected_rows.add(path)
                r = rows[tag] = d['totals'][path]
                former = c['totals'][base+'/'+tag]
                reverse = a['totals'][anchor+'joint/'+tag]
                check(same(former, reverse, MARGIN), path)
                margin(r, former, a['totals'][anchor+'simple/'+tag], reverse, name, path)
            splits(rows, key)
            total = rows['all']
            check(total['n'] == size and total['missing'] == (missing if plan == '4/32' else 0), key)
            check(b['gain'] <= total['gain']+total['fixed'] and
                  b['loss'] <= total['loss']+total['harm'], key)
            views[name] = rows
        # Mixed keeps all profile changes. Additional ones are local active
        # singletons and thus cannot create additional correct q0 decisions.
        for tag in tags:
            mixed, profile, local = (views[k][tag] for k in ('mixed', 'profile', 'local'))
            for field in ('gain', 'harm', 'changed'):
                check(0 <= mixed[field]-profile[field] <= local[field], (prefix, tag, field))
            check(mixed['changed']-profile['changed'] >= mixed['gain']-profile['gain']+
                  mixed['harm']-profile['harm'], (prefix, tag))
            if tag in ('q0', 'routine', 'preparation', 'transition_q0'):
                check(mixed['gain'] == profile['gain'], (prefix, tag, 'q0'))
    check(set(d['totals']) == expected_rows and set(d['blocks']) == expected_blocks, 'dimensions')


def corruptions(d, c, a):
    for row, col in [(d['totals']['r06/4/32/base/transition'], 'h'),
                     (d['blocks']['r05/full/direct'], 'loss')]:
        row[col] += 1
        try:
            verify(d, c, a)
        except ValueError:
            pass
        else:
            raise RuntimeError('missed '+col)
        finally:
            row[col] -= 1


def main():
    c, a = map(reference, PINS)
    d, seal = load('results489a'), load('seal489a')
    fit = seal['training']
    check(d['seal'] == seal and seal['blocks'] == 276 and tuple(seal['methods']) == METHODS and
          fit['previous'] == c['seal']['training'] == a['seal']['training'] and fit['count'] == 37936,
          'training and seal')
    for value in (fit['train'], fit['profile'], seal['observations'], seal['forecasts']):
        check(re.fullmatch('[a-f0-9]{64}', value), 'digest')
    verify(d, c, a)
    corruptions(d, c, a)
    print('485C joint and 486A simple agree. Two in-memory corruptions rejected.')
    print('archive plan rule H E missing H+ H- E+ E- passed pass_six')
    for sources, plan, name in product((('r04','r05'), ('r06',)), PLANS, METHODS):
        paths = [src+'/'+plan+'/'+name for src in sources]
        rows = sum((Counter(d['totals'][p+'/all']) for p in paths), Counter())
        blocks = sum((Counter(d['blocks'][p]) for p in paths), Counter())
        print('+'.join(sources), plan, name, *(rows[k] for k in MARGIN[1:]+MOVES[:4]),
              blocks['passed'], blocks['pass_six'])


if __name__ == '__main__':
    main()
