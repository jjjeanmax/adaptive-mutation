"""Only JSON summaries. No model, replay, Git command or fixture.

The tests cover accounting identities and necessary bounds. They cannot
reconstruct per-call clocks, paired raw histories, truth or intent.
"""
from collections import Counter
from itertools import product
import json
from pathlib import Path
from random import Random

HERE = Path(__file__).resolve().parent
SPEEDS = ('fast', 'slow')
PHASES = tuple('q'+str(i) for i in range(6))
PAUSE = ('codes', 'body', 'use', 'body3', 'use3')
BASE = ('service', 'post', 'remote', 'back', 'read_back', 'primary', 'simple', 'merged')
FIRST = BASE+PAUSE+('return_use', 'read_use', 'preserve', 'back_safe')
REF = ('service', 'remote', 'back', 'body', 'simple', 'read_back')
REASONS = 'no_message wrong set no_request late prefix both origin relative strict'.split()


def need(condition, location):
    if not condition:
        raise ValueError(location)


def load(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def counts(row):
    return all(type(n) is int and n >= 0 for n in row.values())


def clocks(r, where):
    n, h, own, timed = (r[c] for c in ('n', 'h', 'own', 'timed'))
    need(n == sum(r[c] for c in REASONS) and r['e'] == r['wrong'] and
         n == h+r['e']+r['set']+r['no_message'], where)
    # A correct pause without a request contributes H, possibly own, never strict.
    need(timed == h-r['no_request']-r['late']-r['prefix'] and
         timed+r['prefix'] <= own <= timed+r['prefix']+r['no_request'], where)
    need(r['pre_call'] <= r['early']-r['no_request'] <= n-r['no_message'] and
         r['early'] <= n-r['no_message'], where)
    need(r['strict'] <= r['possible'] <= min(r['common'], r['strict']+r['e']+r['set'])
         and timed <= r['common'] <= n-r['prefix']-r['no_request'], where)
    need(r['abs_ok'] == r['strict']+r['relative'] and
         r['rel_ok'] == r['strict']+r['origin'] and
         max(0, r['abs_ok']+r['rel_ok']-timed) <= r['strict'] <=
         min(r['abs_ok'], r['rel_ok']), where)


def paired(r, ctrl, name, where):
    need(r['n'] == ctrl['n'] and r['common'] == ctrl['common'], where)
    for k in ('strict', 'h', 'e'):
        gain, loss = [r[name+'_'+k+'_'+v] for v in ('gain', 'loss')]
        need(r[k]-gain == ctrl[k]-loss >= 0 and ctrl[k]+gain <= r['n'], (where, name, k))


def measures(rows, scope, where):
    def get(name):
        return rows.get(name, Counter())

    for k, r in rows.items():
        clocks(r, (where, k))
        for ref in REF:
            # At call level the body decision is remote, but only BASE rows are stored.
            pair = 'remote' if scope == 'op' and ref == 'body' else ref
            paired(r, get(pair), ref, (where, k))
            if ref == k:
                need(not any(v for c, v in r.items() if c.startswith(k+'_')), (where, k))
        if k in BASE:
            need(not r['early'] and not r['no_request'], (where, k))
    post, remote, back, service, read = map(get, ('post', 'remote', 'back', 'service', 'read_back'))
    for c in ('no_message', 'e', 'h', 'set'):
        need(post[c] == remote[c] == back[c], where)
    for c in ('strict', 'own', 'timed', 'abs_ok', 'rel_ok', 'possible'):
        need(post[c] >= remote[c] >= back[c] and remote[c] >= read[c] and
             service[c] >= read[c], (where, c))
    need(not remote['back_strict_loss'] and not read['service_strict_gain'], where)
    if scope == 'first':
        for k in FIRST[len(BASE):]:
            ref = {'return_use': 'back', 'back_safe': 'back', 'read_use': 'read_back'}.get(k, 'remote')
            for c in ('strict', 'h', 'e'):
                stem = ref+'_'+c
                need(get(k)[stem+'_gain']+get(k)[stem+'_loss'] <= get(k)['early'], (where, k))
        for raw, safe in (('use', 'preserve'), ('return_use', 'back_safe')):
            # Adding q0 to a pause signal can only remove a singleton or exclusion.
            x, y = get(raw), get(safe)
            need(x['early'] == y['early'] and x['pre_call'] == y['pre_call'] and
                 all(0 <= x[c]-y[c] <= x['early'] for c in ('h', 'e', 'strict', 'own')), where)


def waits(rows, where):
    for k in PAUSE:
        r = rows[k]
        need(r['n'] == rows['body']['n'] and r['stale'] <= r['issued'] ==
             r['h']+r['e'] <= r['n'], (where, k))
    for k in ('issued', 'h', 'e', 'stale'):
        need(rows['use'][k] <= rows['body'][k] and rows['use3'][k] <= rows['body3'][k], where)


def series_a(doc):
    seal, blocks, ns = doc['seal'], doc['blocks'], doc['ns']
    need(seal == load('seal487a') and seal['blocks'] == 12 and tuple(seal['wait']) == PAUSE
         and seal['training'] == load('seal485c')['training'] and seal['limit'] == 352_000_000, 'seal A')
    order = list(product(SPEEDS, range(6)))
    Random(48701).shuffle(order)
    need([(r['mode'], r['level']) for r in blocks] == order, 'paired order')
    groups = {k: Counter(r) for k, r in doc['groups'].items()}
    need(all(counts(r) for r in groups.values()), 'count domain')
    rules = {'op': BASE, 'first': FIRST, 'wait': PAUSE, 'monitor': ('placed_loss', 'guarded_loss')}
    split = {'op': ('visible', 'hidden'), 'first': ('visible', 'hidden', 'absent'),
             'wait': ('routine', 'target')}
    for speed in SPEEDS:
        def get(scope, rule, tag='all'):
            return groups.get('/'.join((speed, scope, rule, tag)), Counter())

        for scope, names in rules.items():
            for k in names:
                path = scope+'/'+k+'/all'
                total = get(scope, k)
                parts = [Counter(b['counts'].get(path, {})) for b in blocks if b['mode'] == speed]
                need(all(counts(v) for v in parts) and total == sum(parts, Counter()), (speed, path))
                if scope != 'monitor':
                    for tags in (PHASES, split[scope]):
                        need(total == sum((get(scope, k, t) for t in tags), Counter()), (speed, path, tags))
                if scope == 'op':
                    need(total == sum((get(scope, k, t) for t in ('routine', 'preparation', 'incident')),
                                      Counter()), path)
                    need(get(scope, k, 'q0') == get(scope, k, 'routine')+get(scope, k, 'preparation'), path)
            if scope == 'monitor':
                continue
            for tag in ('all', *PHASES, *split[scope]):
                rows = {k: get(scope, k, tag) for k in names}
                if scope == 'wait':
                    waits(rows, (speed, tag))
                else:
                    measures(rows, scope, (speed, scope, tag))
                    if tag == 'absent':
                        need(all(not v['strict'] and not v['common'] and not v['pre_call']
                                 and v['h'] == v['no_request'] for v in rows.values()), speed)
                    if tag == 'hidden':
                        need(rows['primary']['no_message'] == rows['remote']['n'], speed)
                    if tag == 'visible':
                        need(rows['primary'] == rows['remote'], speed)
        for tag in ('all', *PHASES):
            for k in PAUSE:
                w, f = get('wait', k, tag), get('first', k, tag)
                need(f['early'] <= w['issued']-w['stale'], (speed, k, tag))
        for k in BASE:
            need(get('first', k)['n']-get('first', k, 'absent')['n'] <=
                 get('op', k)['n']-get('op', k, 'routine')['n'], (speed, k))
        for k in ('placed_loss', 'guarded_loss'):
            z, x = get('monitor', k), get('first', 'remote')
            need(z['n'] == x['n'] and z['common'] == x['common'] and
                 z['strict'] <= z['possible_strict'] <= z['common'], (speed, k))
        for b in blocks:
            if b['mode'] != speed:
                continue
            for scope in ('op', 'first', 'wait'):
                local = {k: Counter(b['counts'].get(scope+'/'+k+'/all', {})) for k in rules[scope]}
                if scope == 'wait':
                    waits(local, b['level'])
                else:
                    measures(local, scope, (speed, b['level'], scope))
    for event, scope, key in [('call', 'op', 'remote'), ('pause', 'wait', 'use')]:
        size = sum(groups[s+'/'+scope+'/'+key+'/all']['n'] for s in SPEEDS)
        times = {k.split('/')[1]: v for k, v in ns.items() if k.startswith(event+'/')}
        # The link also carries frames outside the scoring window.
        need(all(counts(v) and v['n'] == times['round_trip']['n'] >= size and
                 v['median'] <= v['p95'] for v in times.values()), event)
        for p in ('median', 'p95'):
            need(times['to_observer'][p] <= times['round_trip'][p], event)
            if scope == 'op':
                need(times['from_start_post'][p] <= times['from_start_remote'][p] <=
                     times['from_start_back'][p] and times['round_trip'][p] <= times['from_start_back'][p], p)


def series_b(doc):
    seal, seen, outcome, ns = (doc[k] for k in ('seal', 'observed', 'retire', 'ns'))
    modes = ('single', 'relay', 'queued', 'fork', 'copy', 'cache')
    rules = ('empty', 'root', 'released')
    need(seal == load('seal487b') and seal['blocks'] == 144 and seal['n'] == 12 and
         tuple(seal['modes']) == modes and tuple(seal['rules']) == rules and
         len(seen) == 12 and len(outcome) == 36 and len(ns) == 48, 'seal B')
    for mode, start in product(modes, ('near', 'later')):
        p = mode+'/'+start+'/'
        need(seen[p[:-1]] == dict(n=12, read=12, retained=12, writes=24 if mode == 'fork' else 12), p)
        for k in (*rules, 'slack'):
            n, low, med, p95, high = ns[p+k]
            need(n == 12 and low <= med <= p95 == high, p+k)
            if k == 'slack':
                need(low >= 0, p)
                continue
            r = Counter(outcome[p+k])
            need(counts(r) and n == r['n'] == r['early']+r['uncertain']+r['ok']+r['late']
                 and r['before']+r['after'] == r['ok'] and r['before_release'] <= r['early'], p+k)
            # t-U cannot be negative for a valid hit and must be below 250 ms.
            need((not r['early'] or low < 0) and
                 (not r['ok'] or high >= 0 and low < 250_000_000), p+k)
            if r['ok'] == n:
                need(low >= 0 and high < 250_000_000, p+k)
                if high < ns[p+'slack'][1]:
                    need(r['before'] == n, p+k)
                if low >= ns[p+'slack'][-1]:
                    need(r['before'] == 0, p+k)
        if mode in modes[:4]:
            need(outcome[p+'released']['ok'] == 12, p)
        elif mode == 'copy':
            need(outcome[p+'released']['early'] == 12, p)
        else:
            need(outcome[p+'released']['late'] == 12, p)


def mutation(row, col, verify, doc):
    row[col] = row.get(col, 0)+1
    try:
        verify(doc)
    except ValueError:
        return
    finally:
        row[col] -= 1
    raise RuntimeError('missed '+col)


def main():
    a, b = load('results487a'), load('results487b')
    series_a(a)
    series_b(b)
    # The shuffled level-zero pairs have routine calls only.
    row = next(block['counts']['first/back/all'] for block in a['blocks'] if block['level'])
    mutation(row, 'strict', series_a, a)
    mutation(b['retire']['copy/near/released'], 'ok', series_b, b)
    for k in ('service', 'remote', 'back', 'return_use', 'read_back', 'read_use', 'preserve'):
        v = sum((Counter(a['groups'][s+'/first/'+k+'/all']) for s in SPEEDS), Counter())
        print(k, 'n/h/e/early/own/strict', *(v[t] for t in ('n', 'h', 'e', 'early', 'own', 'strict')))
    print('487A/B aggregate constraints passed. Two in-memory corruptions rejected.')


if __name__ == '__main__':
    main()
