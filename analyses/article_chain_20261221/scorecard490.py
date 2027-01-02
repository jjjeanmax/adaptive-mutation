"""Recreate comparable panels for 490 from saved counts and model identifiers."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(key):
    d,s = [json.loads((HERE/(prefix+key+'.json')).read_bytes())
           for prefix in ('results','seal')]
    if d['seal'] != s:
        raise ValueError(key)
    return d


def panel():
    a,b = (read('490'+k) for k in 'ab')
    if not a['seal']['training'] == b['seal']['training'] == read('489a')['seal']['training']:
        raise ValueError('different models')
    rows = ['<!-- lab02:490:start -->',
            '| 490А. Первое обращение после перехода | Верно без срока | Исключена истина | В срок у службы | Строго с контролем | Максимум при тех же временах |',
            '|---|---:|---:|---:|---:|---:|']
    for case,label in [('reset_full','Полные'),('reset_gap','Потеря 4/32')]:
        for name,title in [('joint','485В'),('profile','профиль'),('direct','прямое правило')]:
            t = sum((Counter(a['groups'][f'{mode}/first/{case}/{name}/all'])
                     for mode in ('fast','slow')), Counter())
            rows.append(f"| {label}, {title} | {t['h']}/{t['n']} | {t['e']} | "
                        f"{t['own']}/{t['n']} | {t['strict']}/{t['n']} | {t['possible']}/{t['n']} |")
    rows.extend(['','| 490Б. Исключения по содержанию при известной границе | Штатное, обычный порядок | Штатное, подряд | Сравнение, обычный порядок | Сравнение, подряд |',
                 '|---|---:|---:|---:|---:|'])
    for name,title in [('joint','485В'),('profile','Профиль'),('simple','Прямое правило')]:
        cells = [title]
        for goal in ('routine','compare'):
            for pattern in ('regular','series'):
                r = b['totals'][f'seen/{pattern}/{goal}/all/{name}']
                cells.append(f"{r['e']}/{r['n']}")
        rows.append('| '+' | '.join(cells)+' |')
    return '\n'.join([*rows,'<!-- lab02:490:end -->'])


if __name__ == '__main__':
    text = panel()
    if sys.argv[1:] == ['--print']:
        print(text)
    else:
        status = (HERE.parents[1]/'LAB02_STATUS.md').read_text('utf8')
        if len(sys.argv)!=1 or status.count(text)!=1 or status.count('<!-- lab02:490:')!=2:
            raise ValueError('status card mismatch')
        print('490 A and B match the status card.')
