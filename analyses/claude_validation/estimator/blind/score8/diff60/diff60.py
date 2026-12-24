"""Field-by-field differences of score8 reports: orig/ (29a0829) against score8/ (message 60), every example.

Both programs run under python -I on the same example inputs (../examples, which holds the 17 examples of
29a0829 unchanged plus m60_boundaries and m60_exact). The program of 29a0829 is taken with git show into a
temporary directory. Output: diff60.json next to this file. Run: python -I diff60.py <repository>
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
NEW = HERE.parent / 'score8.py'
EX = HERE.parent / 'examples'
OLD = None  # the program of 29a0829, written by old_program()
SCORE8 = 'analyses/claude_validation/estimator/blind/score8/score8.py'


def old_program(repo, tmp):
    r = subprocess.run(['git', '-C', str(repo), 'show', '29a0829:' + SCORE8], capture_output=True)
    if r.returncode:
        raise SystemExit('git show 29a0829 failed: ' + r.stderr.decode('utf-8', 'replace')[:300])
    path = Path(tmp) / 'score8_29a0829.py'
    path.write_bytes(r.stdout)
    return path


def run(prog, d, *extra):
    out = subprocess.run([sys.executable, '-I', '-B', str(prog), 'score', str(d), *extra], capture_output=True)
    return out.returncode, json.loads(out.stdout)


def flat(value, path=()):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flat(v, path + (k,))
    elif isinstance(value, list) and value and all(isinstance(x, dict) for x in value):
        for i, v in enumerate(value):
            yield from flat(v, path + (i,))
    else:
        yield path, value


def window_key(w):
    return w['task'], w['window']


def main():
    global OLD
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        OLD = old_program(sys.argv[1], tmp)
        compare_all()


def compare_all():
    result = {}
    for d in sorted(p for p in EX.iterdir() if (p / 'plan.json').exists()):
        c_old, old = run(OLD, d, '--consumer')
        c_new, new = run(NEW, d, '--consumer')
        entry = dict(exit=[c_old, c_new])
        o_main = {k: v for k, v in old.items() if k != 'consumer'}
        n_main = {k: v for k, v in new.items() if k != 'consumer'}
        entry['main_equal'] = o_main == n_main
        if 'consumer' in old:
            oc, nc = old['consumer'], new['consumer']
            entry['header'] = {k: [oc.get(k), nc.get(k)] for k in ('version', 'expiry_ns') if oc.get(k) != nc.get(k)}
            # per window and model
            ow = {window_key(w): w for w in oc['windows']}
            nw = {window_key(w): w for w in nc['windows']}
            assert ow.keys() == nw.keys()
            rows = []
            for key in sorted(ow):
                a, b = ow[key], nw[key]
                for f in a:
                    if f != 'models' and a[f] != b[f]:
                        rows.append([key[0], key[1], '-', f, a[f], b[f]])
                for m in a['models']:
                    am, bm = a['models'][m], b['models'][m]
                    for f in sorted(set(am) | set(bm)):
                        if f in ('at_cut', 'at_deadline'):
                            for g in ('holders', 'outcomes', 'stale'):
                                if am[f][g] != bm[f][g]:
                                    rows.append([key[0], key[1], m, f + '.' + g, am[f][g], bm[f][g]])
                            if am[f]['order_differs'] or bm[f]['uncertain']:
                                rows.append([key[0], key[1], m, f + '.order_differs->uncertain',
                                             am[f]['order_differs'], bm[f]['uncertain']])
                        elif f == 'after_newer':
                            if any(bm[f]):
                                rows.append([key[0], key[1], m, f, None, bm[f]])
                        elif am.get(f) != bm.get(f):
                            rows.append([key[0], key[1], m, f, am.get(f), bm.get(f)])
            entry['windows'] = rows
            # counters
            crow = []
            for cond in oc['conditions']:
                for m in oc['conditions'][cond]:
                    a = dict(flat(oc['conditions'][cond][m]))
                    b = dict(flat({k: v for k, v in nc['conditions'][cond][m].items()
                                   if k not in ('transitions', 'closure')}))
                    for path in sorted(set(a) | set(b), key=str):
                        if a.get(path) != b.get(path):
                            crow.append([cond, m, '.'.join(map(str, path)), a.get(path), b.get(path)])
                    tr = nc['conditions'][cond][m]
                    crow.append([cond, m, 'transitions (new)', None, tr['transitions']])
                    crow.append([cond, m, 'closure (new)', None, tr['closure']])
            entry['counters'] = crow
            entry['transitions'] = [[t['task'], t['t_change_ns'], t['closure'],
                                     {m: [v['status'], v['late_receipt']] for m, v in t['models'].items()}]
                                    for t in nc['transitions']]
        result[d.name] = entry
    (HERE / 'diff60.json').write_text(json.dumps(result, ensure_ascii=False, indent=1) + '\n', encoding='utf-8',
                                      newline='\n')
    for k, v in result.items():
        print(k, v['exit'], 'main_equal', v['main_equal'], 'window rows', len(v.get('windows', [])),
              'late_receipt', sum(m[1] for t in v.get('transitions', []) for m in t[3].values()))


if __name__ == '__main__':
    main()
