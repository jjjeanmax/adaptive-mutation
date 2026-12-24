"""Print the per-order tables of ISO64.md from RESULT.json (no number is typed by hand).

Run: python -I -B tables_iso.py OUT_DIR [--check]   -> OUT_DIR/tables64_iso.md
    --check  compare with the stored tables64_iso.md byte for byte (exit 1 on a difference); nothing is written.
Cell format of mismatches: decision set / unambiguous answer / full answer / no reply.
"""
import json
import sys
from pathlib import Path

ORDERS = ['alt_ab', 'alt_ba', 'swing', 'block_ab', 'block_ba', 'time_end', 'rnd1', 'rnd2', 'rnd3']


def cell(x):
    return '%d/%d/%d/%d' % (x['possible'], x['single'], x['full'], x['missing']) if x else '—'


def main(out_dir, check=False):
    out_dir = Path(out_dir)
    r = json.loads((out_dir / 'RESULT.json').read_bytes())
    rows = {(x['estimator'], x['comparison'], x['variant'], x['order']): x for x in r['rows']}
    out = []
    for est in ('live92', 'live96'):
        out += ['', '**%s**' % est, '',
                '| Вариант | Порядок | Знаменатель (с раздельным, тот же ключ) | Расхождения | Знаменатель (V2: исходный ключ; V3: kA с kB) | Расхождения |',
                '|---|---|---|---|---|---|']
        for v in ('V1', 'V2', 'V3'):
            for o in ORDERS:
                a = rows[est, 'same_key', v, o]
                b = rows.get((est, 'orig_key', v, o)) or rows.get((est, 'pair', v, o))
                out.append('| %s | %s | %d | %s | %s | %s |' % (v, o, a['denominator'], cell(a),
                                                                b['denominator'] if b else '—', cell(b)))
    out += ['', '**Контроль: объединяющая заглушка (не оцениватель), случай 0**', '',
            '| Сравнение | Вариант | Порядок | Знаменатель | Расхождения |', '|---|---|---|---|---|']
    for k in sorted(k for k in rows if k[0] == 'stub'):
        out.append('| %s | %s | %s | %d | %s |' % (k[1], k[2], k[3], rows[k]['denominator'], cell(rows[k])))
    data = ('\n'.join(out).lstrip('\n') + '\n').encode('utf-8')
    if check:
        same = (out_dir / 'tables64_iso.md').read_bytes() == data
        print('check: ' + ('OK, tables64_iso.md reproduced' if same else 'DIFFERS: tables64_iso.md'))
        return 0 if same else 1
    (out_dir / 'tables64_iso.md').write_bytes(data)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1], check='--check' in sys.argv[2:]))
