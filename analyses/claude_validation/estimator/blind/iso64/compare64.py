"""Compare decisions of interleaved and separate runs (run64 outputs). Writes RESULT.json and tables64.md.

Run: python -I -B compare64.py OUT_DIR [--check]
    --check  recompute from OUT_DIR/runs and compare with the stored RESULT.json and tables64.md byte for byte
             (exit 1 on a difference); nothing is written.

Normalised decision of one task, one unit (live92 window / live96 tick) and one model:
    possible  the set of possible phases (sorted list)              -> 'decision set'
    single    its only element if the set has one element, else None -> 'unambiguous answer'
    full      the canonical JSON of the whole answer of that model without the pseudonyms
              (live92: possible, reason, probabilities; live96: tick, possible, reason, request_ns, cut_ns,
              deadline_ns, source_status, current, interval)
    content   full without the absolute times of the task clock (live96: without tick, request_ns, cut_ns,
              deadline_ns; live92: equal to full). Used where units of two tasks of different length are aligned
              from the end (sensitivity, control_other_history): there the absolute tick differs by construction.
Models: live92 ordered and background; live96 one decision per tick ('policy', its other fields are inside full).
A unit without a valid reply in the run under test or in the reference is a mismatch of kind 'missing'.
Denominator of a comparison = tasks x units x models compared, every planned unit counted.

Comparisons per case, estimator, variant and order:
  same_key   every task of an interleaved run vs the separate run of the same history under the same key (V1, V2, V3);
  orig_key   V2 only: the same history vs its separate run under its original key (decision follows the history);
  pair       V3 only: task under kA vs task under kB of the same interleaved run (identical histories);
  control_other_history  V2 only: a task vs the separate run of the OTHER history under the same key, units aligned
             from the end (must differ somewhere if the histories are distinguishable: sensitivity of the check).
Plus: key invariance of separate runs (sep_a_kA vs sep_a_kB, sep_b_kB vs sep_b_kA), paced vs unpaced runs, the
merged control stub (its interleaved runs vs its own separate runs; its separate runs vs live92), and sensitivity
(sep_a vs sep_b aligned from the end, and at the last window, where the observable content is identical).
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

MODELS = {'live92': ('ordered', 'background'), 'stub': ('ordered', 'background'), 'live96': ('policy',)}
KINDS = ('possible', 'single', 'full', 'content', 'missing')
CLOCK_FIELDS = ('tick', 'request_ns', 'cut_ns', 'deadline_ns')


def pack(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(',', ':'))


def norm_answer(possible, full):
    p = sorted(possible)
    content = {k: v for k, v in full.items() if k not in CLOCK_FIELDS}
    return dict(possible=p, single=p[0] if len(p) == 1 else None, full=pack(full), content=pack(content))


def decisions(run, session):
    """{task: {unit: {model: normalised}}} from one run log. A reply whose scope (session, task, unit) differs from
    the request it answers is dropped and counted as 'missing'."""
    est = run['estimator']
    out = defaultdict(dict)
    for (task, unit), raw in zip(run['sent'], run['replies']):
        if raw is None:
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            continue
        if est in ('live92', 'stub'):
            if (r.get('session'), r.get('task'), r.get('window')) != (session, task, unit):
                continue
            out[task][unit] = {m: norm_answer(a['possible'], a) for m, a in r['answers'].items()}
        else:
            if (r.get('session'), r.get('task'), r.get('tick')) != (session, task, unit):
                continue
            full = {k: v for k, v in r.items() if k not in ('session', 'task')}
            out[task][unit] = {'policy': norm_answer(r['possible'], full)}
    return out


def compare(got, ref, units, models, align=None):
    """Mismatch counts of got vs ref over the given units. got/ref: {unit: {model: normalised}}.
    align: optional function unit -> unit of ref. Returns dict(denominator, possible, single, full, missing,
    where=[(unit, model, kinds)])."""
    res = dict(denominator=0, possible=0, single=0, full=0, content=0, missing=0, where=[])
    for u in units:
        ru = align(u) if align else u
        for m in models:
            res['denominator'] += 1
            a, b = got.get(u, {}).get(m), ref.get(ru, {}).get(m)
            if a is None or b is None:
                res['missing'] += 1
                res['where'].append((u, m, ['missing']))
                continue
            kinds = [k for k in ('possible', 'single', 'full', 'content') if a[k] != b[k]]
            for k in kinds:
                res[k] += 1
            if kinds:
                res['where'].append((u, m, kinds))
    return res


def add(total, part):
    for k in ('denominator',) + KINDS:
        total[k] = total.get(k, 0) + part[k]
    return total


def units_of(est, n_windows):
    return list(range(1, n_windows + 1)) if est in ('live92', 'stub') else list(range(4, 4 * n_windows + 1))


def from_end(units_got, units_ref):
    """Alignment of the last min(len) units of two tasks of different length (end to end)."""
    k = min(len(units_got), len(units_ref))
    pairs = dict(zip(units_got[-k:], units_ref[-k:]))
    return units_got[-k:], pairs.__getitem__


def main(out_dir, check=False):
    out_dir = Path(out_dir)
    plan = json.loads((out_dir / 'plan64.json').read_bytes())
    runs = {}
    for p in sorted((out_dir / 'runs').glob('*/case*/*.json')):
        d = json.loads(p.read_bytes())
        runs[d['estimator'], d['case'], d['name']] = d
    health = dict(runs=len(runs), rc_nonzero=sum(d['returncode'] != 0 for d in runs.values()),
                  problems=sum(bool(d['problems']) for d in runs.values()),
                  killed_at_stop=sum(d['killed_at_stop'] for d in runs.values()),
                  stderr_nonempty=sum(bool(d['stderr_tail']) for d in runs.values()),
                  trailing_stdout=sum(d['trailing_stdout'] for d in runs.values()),
                  replies=sum(sum(r is not None for r in d['replies']) for d in runs.values()),
                  requests=sum(d['n_requests'] for d in runs.values()))
    dec = {k: decisions(d, plan['cases'][d['case']]['session']) for k, d in runs.items()}
    table = defaultdict(dict)        # (est, comparison, variant, order) -> totals
    details = []
    extra = defaultdict(dict)

    def put(key, res, case, note):
        add(table[key], res)
        if res['where']:
            details.append(dict(key=list(key), case=case, note=note, where=res['where'][:20],
                                count=len(res['where'])))

    for case in plan['cases']:
        c = case['case']
        n = {h: len(case['hist'][h]) for h in ('a', 'b')}
        kname = {case['key_a']: 'kA', case['key_b']: 'kB'}
        for est in ('live92', 'live96', 'stub'):
            models = MODELS[est]
            sep = {}
            for (e, cc, name), d in runs.items():
                if e == est and cc == c and name.startswith('sep_'):
                    _, h, k = name.split('_')
                    key = case['key_a'] if k == 'kA' else case['key_b']
                    sep[h, k] = dec[e, cc, name].get(key, {})
            if not sep:
                continue
            # key invariance of separate runs
            for h in ('a', 'b'):
                if (h, 'kA') in sep and (h, 'kB') in sep:
                    r = compare(sep[h, 'kA'], sep[h, 'kB'], units_of(est, n[h]), models)
                    put((est, 'sep_key_invariance', 'separate', '-'), r, c, 'history %s' % h)
            # sensitivity: separate decisions of the two histories, aligned from the end, and at the last window
            ua, ub = units_of(est, n['a']), units_of(est, n['b'])
            if ('a', 'kA') in sep and ('b', 'kB') in sep:
                ug, al = from_end(ua, ub)
                r = compare(sep['a', 'kA'], sep['b', 'kB'], ug, models, al)
                put((est, 'sensitivity_a_vs_b_from_end', 'separate', '-'), r, c, 'expected > 0')
                last_units = ug[-1:] if est != 'live96' else ug[-4:]
                r2 = compare(sep['a', 'kA'], sep['b', 'kB'], last_units, models, al)
                put((est, 'sensitivity_last_window', 'separate', '-'), r2, c, 'identical last window')
                extra[est]['case%d_last_window' % c] = {k: r2[k] for k in ('denominator', 'possible', 'single',
                                                                         'full', 'content')}
            for (e, cc, name), d in runs.items():
                if e != est or cc != c or name.startswith('sep_'):
                    continue
                variant, order = d['variant'], d['order']
                paced = name.startswith('paced_')
                if paced and variant == 'separate':
                    h = name.split('_')[-1]
                    key = case['key_a'] if h == 'a' else case['key_b']
                    r = compare(dec[e, cc, name].get(key, {}), sep[h, kname[key]], units_of(est, n[h]), models)
                    put((est, 'paced_vs_unpaced', 'separate', '-'), r, c, name)
                    continue
                got = dec[e, cc, name]
                tasks = [(t['key'], t['history']) for t in d['tasks']]
                comp = 'paced_vs_separate' if paced else 'same_key'
                for key, h in tasks:
                    r = compare(got.get(key, {}), sep[h, kname[key]], units_of(est, n[h]), models)
                    put((est, comp, variant, order), r, c, '%s under %s' % (h, kname[key]))
                if paced:
                    continue
                if variant == 'V2':
                    for key, h in tasks:
                        orig = 'kA' if h == 'a' else 'kB'
                        r = compare(got.get(key, {}), sep[h, orig], units_of(est, n[h]), models)
                        put((est, 'orig_key', variant, order), r, c, '%s under %s vs %s' % (h, kname[key], orig))
                        other = 'b' if h == 'a' else 'a'
                        ug, al = from_end(units_of(est, n[h]), units_of(est, n[other]))
                        r = compare(got.get(key, {}), sep[other, kname[key]], ug, models, al)
                        put((est, 'control_other_history', variant, order), r, c, 'expected > 0')
                if variant == 'V3':
                    (k1, _), (k2, _) = tasks
                    r = compare(got.get(k1, {}), got.get(k2, {}), units_of(est, n['a']), models)
                    put((est, 'pair', variant, order), r, c, 'kA vs kB, same history')
        # merged control stub vs live92 separate
        for h, k in (('a', 'kA'), ('b', 'kB')):
            sname = 'sep_%s_%s' % (h, k)
            if ('stub', c, sname) in dec:
                key = case['key_a'] if k == 'kA' else case['key_b']
                r = compare(dec['stub', c, sname].get(key, {}), dec['live92', c, sname].get(key, {}),
                            units_of('live92', n[h]), MODELS['live92'])
                put(('stub', 'stub_sep_vs_live92_sep', 'separate', '-'), r, c, sname)

    rows = []
    for key in sorted(table):
        t = table[key]
        rows.append(dict(estimator=key[0], comparison=key[1], variant=key[2], order=key[3],
                         **{k: t[k] for k in ('denominator',) + KINDS}))

    def total(est, comp, variants=None):
        t = {}
        for r in rows:
            if r['estimator'] == est and r['comparison'] == comp and (variants is None or r['variant'] in variants):
                add(t, r)
        return t

    summary = {}
    for est in ('live92', 'live96', 'stub'):
        summary[est] = {}
        for comp in ('same_key', 'orig_key', 'pair', 'control_other_history', 'sep_key_invariance',
                     'paced_vs_unpaced', 'paced_vs_separate', 'sensitivity_a_vs_b_from_end',
                     'sensitivity_last_window', 'stub_sep_vs_live92_sep'):
            t = total(est, comp)
            if t:
                summary[est][comp] = t
        for v in ('V1', 'V2', 'V3'):
            t = total(est, 'same_key', (v,))
            if t:
                summary[est]['same_key_' + v] = t
    import hashlib
    idx = json.loads((out_dir / 'runs' / 'index.json').read_bytes())
    m92p, m96p = out_dir / 'copy' / 'copy_manifest.json', out_dir / 'copy96' / 'copy96_manifest.json'
    if m92p.exists() and m96p.exists():
        m92, m96 = json.loads(m92p.read_bytes()), json.loads(m96p.read_bytes())
        copies = dict(copy1009228=dict(commit=m92['repo_commit'], files=m92['files'],
                                       manifest87_equals_pin=m92['manifest87_equals_pin'],
                                       manifest_mismatches=len(m92['manifest_mismatches'])),
                      copy91126bb9=dict(commit=m96['repo_commit'], files=m96['files'], probe_ok=m96['probe_ok']))
    else:
        # the private copies are not kept with the results: their summary is taken from the stored RESULT.json
        old = json.loads((out_dir / 'RESULT.json').read_bytes())['inputs']
        copies = {k: old[k] for k in ('copy1009228', 'copy91126bb9')}
    inputs = dict(plan_sha256=idx['plan_sha256'], python=idx['python'], live92_sha256=idx['live92_sha256'],
                  live96_sha256=idx['live96_sha256'], stub_sha256=idx['stub_sha256'], **copies,
                  code={n: hashlib.sha256((out_dir / n).read_bytes()).hexdigest()
                        for n in ('gen64.py', 'run64.py', 'compare64.py', 'stub_merged.py', 'build_copy96.py',
                                  'test_iso64.py')})
    result = dict(version='iso64-result/1', inputs=inputs, note='synthetic check of the independence of task histories; not phase '
                  'accuracy; Windows 11, one machine', health=health, summary=summary, rows=rows,
                  last_window=extra, mismatch_details=details,
                  definitions=dict(possible='set of possible phases', single='the only element of the set or None',
                                   full='whole answer of the model without pseudonyms',
                                   content='full without the absolute task-clock fields (live96: tick, request_ns, '
                                           'cut_ns, deadline_ns); equal to full for live92',
                                   missing='no valid reply for the unit in one of the two runs',
                                   denominator='tasks x units x models'))
    lines = ['| Оцениватель | Сравнение | Вариант | Порядок | Знаменатель | Множество | Однозначный | Полный ответ | Без часов задачи | Нет ответа |',
             '|---|---|---|---|---|---|---|---|---|---|']
    for r in rows:
        lines.append('| %s | %s | %s | %s | %d | %d | %d | %d | %d | %d |' % (
            r['estimator'], r['comparison'], r['variant'], r['order'], r['denominator'], r['possible'],
            r['single'], r['full'], r['content'], r['missing']))
    produced = {'RESULT.json': (json.dumps(result, sort_keys=True, indent=1) + '\n').encode(),
                'tables64.md': ('\n'.join(lines) + '\n').encode()}
    if check:
        differ = [n for n, b in produced.items() if (out_dir / n).read_bytes() != b]
        print('check: ' + ('OK, RESULT.json and tables64.md reproduced' if not differ else 'DIFFERS: ' + ', '.join(differ)))
        return 1 if differ else 0
    for n, b in produced.items():
        (out_dir / n).write_bytes(b)
    print(json.dumps(dict(health=health, summary=summary), indent=1, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], check='--check' in sys.argv[2:]))
