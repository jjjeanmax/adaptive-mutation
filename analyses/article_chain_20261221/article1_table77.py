"""Verify the display of all 120 matched pairs against the archive-backed recount."""
import json
from article1_recovery76 import PATH, REVIEW, blob, check, main as verify_series

TABLE = '68ec12ae004ba2913f9233d0a8a161d9ce67e9b9'
METHOD = {'πcache':'cached_ip', 'πrefresh':'refresh_after_failure',
          'πeach':'resolve_each_request', 'πgw':'gateway'}
STATUS = {'recovered':'восст.', 'censored':'ценз.', 'no_disruption':'нет'}


def durations(r):
    for name in 'bfe':
        value = r[f'T_{name}_ns']
        lower = r[f'lower_{name}_ns']
        if value is not None:
            check(lower is None)
            yield f'{value/1_000_000:.3f}'
        elif lower is not None:
            yield f'≥ {lower/1_000_000:.3f}'
        else:
            yield 'нет'


def verify_table():
    raw = blob(TABLE, PATH+'pairs120.json')
    check(raw == blob(REVIEW, PATH+'pairs120.json'))
    data = json.loads(raw)
    by = {(r['block'],r['strategy'],r['client'],r['mode']):r for r in data['rows']}
    check(len(by) == 480)
    seen, changes = set(), []
    strategy = None
    for line in blob(TABLE, PATH+'PAIRS120.md').decode('utf-8').splitlines():
        if line.startswith('## Пары:'):
            strategy = METHOD[line.split('(')[-1].rstrip(')')]
        if not line.startswith('| '):
            continue
        cells = line.strip('|').strip().split(' | ')
        if cells[0] == 'Cⱼ':
            changes.extend(map(int,cells[1:]))
        if not cells[0].isdigit():
            continue
        block = int(cells[0])
        check((strategy,block) not in seen and strategy and 1 <= block <= 30)
        seen.add((strategy,block))
        expected = [str(block)]
        for role in ('probe','legit'):
            static, changed = [by[block,strategy,role,mode] for mode in ('static','switch')]
            x, y = static['lost'], changed['lost']
            expected.extend([f'{x} / {y}', str(y-x), STATUS[changed['status']]])
            if role == 'probe':
                k = changed['first_fail_slot']
                tag = 'пропуск: ' if changed['first_fail_kind']=='skipped_busy' else ''
                expected.append('нет' if k is None else f"k={k}, {tag}{changed['first_fail_outcome']}")
            expected.extend(durations(changed))
        if cells != expected:
            raise ValueError((strategy,block,cells,expected))
    check(len(seen) == 120 and len(changes) == 30 and sum(changes)==1139)
    check(changes == [by[j,'cached_ip','probe','switch']['lost'] -
                      by[j,'refresh_after_failure','probe','switch']['lost'] for j in range(1,31)])
    print('Checked 120 displayed rows, both clients, 30 block contrasts and 1139/1200.')


if __name__ == '__main__':
    verify_series()
    verify_table()
