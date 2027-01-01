"""Check the published 459 comparisons without opening local trial records."""
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_memory457 import FOLDER, HERE, ROOT, frozen, read, require


def totals(c, key):
    rows = [c['stages'][key+'/q'+str(i)] for i in range(6)]
    for v in rows:
        # 'unknown' counts only the full six-state set. Smaller ties are also possible.
        require(0 <= v['unknown'] <= v['n'] - v['h'] - v['e'], key)
        require(v['first'] <= v['early'] <= v['w'], key)
        require(v['clean'] <= v['early'] and v['clean'] + v['excluded'] <= v['w'], key)
    return tuple(sum(v[k] for v in rows) for k in ('n', 'h', 'e', 'w', 'first', 'early', 'clean'))


def check_policies(a, c):
    require((a['seal']['training'], a['seal']['positions']) == (72, 60480), 'training')
    for mode in ('full', 'loss', 'slow'):
        group = a['tables'][mode+'/all']
        require(group['phase'] == group['direct'], mode)
        for model in ('base', 'both'):
            r = c['actions'][mode+'/'+model]
            require((r['scheduled'], r['scheduled_diff']) == (276, 0), mode)
    r = c['actions']['full/both']
    require((r['n'], r['diff'], r['before'], r['before_diff']) == (129600, 38, 62576, 14), 'grid')
    for sub, count, common in [('all', 138, 20), ('goal', 23, 1), ('remaining', 9, 0)]:
        check = a['tables']['full/'+sub]['audit']
        require((check['pairs'], check['same_input']) == (count, common), sub)
    require(a['counts']['pre_both'] == 14, 'already served')
    for name, two, five, rejects in [('never', (3, 3), (5, 5), 0), ('always', (0, 0), (0, 0), 2),
                                    ('repeat', (0, 0), (0, 0), 2), ('direct', (1, 2), (1, 2), 1),
                                    ('phase', (1, 2), (1, 2), 1)]:
        s = a['tables']['full/remaining'][name]
        for field, interval in [('two', two), ('five', five), ('end', (9, 9)), ('rejects', (rejects, rejects))]:
            require((s[field+'_lo'], s[field+'_hi']) == interval, (name, field))
    slow = a['tables']['slow/goal']['never']
    require((slow['two_lo'], slow['five_lo']) == (15, 18), 'slow horizons')


def check_transitions(c, report):
    for key, counts in {
        'full/base': (259200, 246050, 12275, 3116, 1392, 2761, 1356),
        'full/both': (259200, 252258, 6676, 3116, 1380, 2972, 1345),
        'loss/base': (259200, 195090, 17553, 3116, 1097, 2717, 1381),
        'loss/both': (259200, 252874, 6115, 3116, 1300, 3012, 1261),
        'slow/base': (518400, 492028, 24584, 3116, 1377, 2311, 1327),
        'slow/both': (518400, 504442, 13375, 3116, 1378, 2288, 1334),
    }.items():
        require(totals(c, key) == counts, key)
    for i, subscript in enumerate('₀₁₂₃₄₅'):
        r = c['stages']['full/both/q'+str(i)]
        rate = f"{100*r['e']/r['n']:.2f}".replace('.', ',')
        cells = [f'q{subscript}', f"{r['h']:,} / {r['n']:,}".replace(',', ' '), rate]
        cells += [f"{r[k]:,}".replace(',', ' ') for k in ('w', 'first', 'early', 'excluded', 'clean')]
        require('| '+' | '.join(cells)+' |' in report, 'table q'+str(i))
    require(c['stages']['full/base/q4']['e'] == 1638 and c['stages']['full/both/q4']['e'] == 503, 'q4')


def check_delivery(b):
    for mode in ('visible', 'missing', 'stale', 'wrong'):
        group = b['metrics'][mode]
        expected = {'allow': (1134, 378, 0), 'route': (1134, 0, 378), 'phase': (972, 324, 216)}
        for rule in ('direct', 'dynamic', 'combined'):
            counts = (1080, 324, 108) if rule == 'combined' else (756, 0, 756)
            expected[rule] = {'visible': (1512, 0, 0), 'wrong': expected['allow']}.get(mode, counts)
        for name, outcome in expected.items():
            r = group[name]
            require(tuple(r[k] for k in ('single', 'double', 'empty')) == outcome, (name, mode))
            require(r['n'] == r['finished_by_deadline'] == sum(outcome) == 1512, name)
    v = b['metrics']['visible']
    require((v['dynamic']['timely'], v['combined']['timely']) == (63, 54), 'early decisions')


def main():
    # The corrected version of capture459.py is part of the later 459c seal.
    a = frozen('459', ['PLAN459.md', '@phase_occupancy459.py'])
    b = frozen('459b', ['PLAN459B.md', 'capture459b.py', '@phase_recredit459b.py'])
    c = frozen('459c', ['PLAN459C.md', 'capture459c.py', 'capture459.py', '@phase_period459c.py'])
    report = read(FOLDER+'REPORT459.md')
    check_policies(a, c)
    check_transitions(c, report)
    check_delivery(b)
    for name in ('REPORT459.md', 'EXTERNAL459.md'):
        for link in re.findall(r'\]\(([^)]+)\)', read(FOLDER+name)):
            if not re.match(r'[a-zA-Z]+:|#|/', link):
                path = (HERE / link.split('#')[0]).resolve()
                require(path.is_relative_to(ROOT) and path.exists(), link)
    for name in ('PROJECT_MEMORY.md', 'LAB02_STATUS.md'):
        line = next(s for s in read(name).splitlines() if FOLDER+'REPORT459.md' in s and s.startswith('**'))
        require(all(v in line for v in ('503/7 257', '1 345/3 116', '0/276')), name)
    print('459 checks passed: paired outcomes, transition table, repeated delivery, links and memory')


if __name__ == '__main__':
    main()
