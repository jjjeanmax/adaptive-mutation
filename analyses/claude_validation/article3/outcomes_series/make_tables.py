"""Таблицы и итоговый документ из outcomes_series.json (без ручного переписывания чисел).

    python -I -X utf8 -B make_tables.py --json outcomes_series.json [--out out/tables.md]
    python -I -X utf8 -B make_tables.py --json outcomes_series.json \
        --document out/part_head.md out/part_tail.md --out OUTCOMES_SERIES.md
    python -I -X utf8 -B make_tables.py --from-git <путь к репозиторию> [--safe-directory] \
        [--outcome79 out/outcome79_run.json] --document out/part_head.md out/part_tail.md --out DIR/OUTCOMES_SERIES.md

В режиме --from-git JSON сначала порождает outcomes_series.py (тот же каталог) из закреплённых
коммитов (список — в начале outcomes_series.py и в таблице источников документа):
contrast26 9c0c109, ledger48 9dfeb3f, approval49 4e40c50, reservation 768ff12, joint55 a94a90d.

Все числа текста документа берутся из JSON подстановками вида {{путь}} или {{формат:путь}}:
путь — ключи через точку; c26/l48/a49/res — series.<серия>, sum — summary.  Форматы: ms (нс → мс,
одна цифра после запятой), ns (нс с разделением разрядов), range (a…b), srange (−a…+b).
Неразрешённая подстановка — ошибка.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ORDER = ('contrast26', 'ledger48', 'approval49', 'reservation')
FIVE = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')
RES = ('static', 'phase', 'linked', 'direct', 'reactive')
ALL = FIVE + RES[2:]
ALIAS = dict(c26='series.contrast26', l48='series.ledger48', a49='series.approval49',
             res='series.reservation', sum='summary')
PLACEHOLDER = re.compile(r'\{\{([^{}]+)\}\}')


def ch(d):
    return d.get('aS', 0) + d.get('aE', 0)


def sources_table(r):
    rows = ['| Серия | Архив: путь на коммите | Закреплённый коммит архива | План / код | Задач | Блоков | Политик |',
            '|---|---|---|---|---:|---:|---:|']
    for name in ORDER:
        s = r['series'].get(name)
        if s is None:
            continue
        plan = s['plan'] + (' (PLAN.md; план и код в одном коммите)' if s['plan'] == s['code'] else '')
        rows.append('| %s | `%s` | %s | %s / %s | %d | %d | %d |' % (
            name, s['path'], s['revision_full'], plan, s['code'], s['tasks'], s['blocks'], len(s['policies'])))
    j = r['pins']['joint55']
    rows.append('| joint55 (горизонт) | `%s` | %s | — | — | — | — |' % (j['path'], j['commit']))
    return '\n'.join(rows)


def quadruple_table(r):
    rows = ['| Серия | Политика | Применено изменений | Сорвано штатных | Не достигнуто дополнительных целей '
            '| Благоприятных блоков | Из благоприятных: дополнительная с 2 частями из 3, время не вышло |',
            '|---|---|---:|---:|---:|---:|---:|']
    for name in ORDER:
        s = r['series'].get(name)
        if s is None:
            continue
        for p in ALL:
            v = s['policies'].get(p)
            if v is None or v['changed_applied'] == 0:
                continue
            rows.append('| %s | %s | %d | %d | %d | %d | %d из %d |' % (
                name, p, v['changed_applied'], v['regular_failed_4steps'], v['extra_blocked_4steps'],
                v['favourable_blocks_4steps'], v['favourable4_extra_two_parts_open'], v['favourable_blocks_4steps']))
    return '\n'.join(rows)


def policy_table(name, s):
    nb = s['blocks']
    rows = ['| Политика | Предложено изменений из %d | Допущено | Применено | Штатная: 3 фрагмента за 4 шага из %d '
            '| Дополнительная: без 3 фрагментов за 4 шага из %d | Норматив фона из %d | Благоприятных блоков за 4 шага из %d '
            '| Без окончательного исхода после 4 шагов (штатн./доп.) | Исход к 3 с: получено / не получено / вне горизонта '
            '| Благоприятных блоков к 3 с, границы (с нормативом фона) |' % (2 * nb, nb, nb, 2 * nb, nb),
            '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    pols = FIVE if name != 'reservation' else RES
    for p in pols:
        v = s['policies'].get(p)
        if v is None:
            rows.append('| %s | не измерен | не измерен | не измерен | не измерен | не измерен | не измерен | не измерен '
                        '| не измерен | не измерен | не измерен |' % p)
            continue
        rows.append('| %s | %d | %d | %d | %d | %d | %d | %d | %d (%d/%d) | %d / %d / %d | %d…%d |' % (
            p, ch(v['proposal']), ch(v['admitted']), ch(v['applied']), v['regular_three_parts_4steps'],
            v['extra_blocked_4steps'], v['background_norm_met'], v['favourable_blocks_4steps'],
            v['unfinished_after_4steps'], v['unfinished_regular'], v['unfinished_extra'],
            v['by3_known_delivered'], v['by3_known_absent'], v['by3_outside_horizon'],
            *v['favourable_blocks_3s_bounds']))
    return '\n'.join(rows)


def information(v):
    info = v['rule_information']
    if info['same']:
        return 'одинаковы (%s)' % ' + '.join(info['first'])
    return '**различаются**: 1-я — %s; 2-я — %s' % (' + '.join(info['first']), ' + '.join(info['second']))


def pair_table(name, s):
    nb = s['blocks']
    rows = ['| Пара | Сведения, переданные правилу | Блоков: разные предложения | разные допуски | разные применения '
            '| разные итоги 4 шагов (хотя бы в одной задаче) | разная благоприятность за 4 шага '
            '| из них определены к 3 с | Благоприятность к 3 с: определена в обеих / из них различие / не определена '
            '| Задач с равными входами из %d: записи (строго) / признаки правила '
            '| из равных по признакам — разные предложения | Совместно за 4 шага: оба / только 1-я / только 2-я / ни одна |'
            % (2 * nb),
            '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
    for key, v in s['pairs'].items():
        a, b = key.split('/')
        bd, td, j = v['blocks_differ'], v['tasks_differ'], v['favourable4_joint']
        f3 = v['favourable3_blocks']
        rows.append('| %s | %s | %d | %d | %d | %d | %d | %d | %d / %d / %d | %d (%d) / %d | %d | %d / %d / %d / %d |' % (
            key, information(v), bd['proposal'], bd['admitted'], bd['applied'], bd['result4_any_task'],
            bd['favourable4'], bd['favourable4_differ_determined3'],
            f3.get('determined_both', 0), f3.get('determined_differ', 0), f3.get('undetermined', 0),
            td['inputs_equal'], td['inputs_equal_strict'], td['inputs_equal_rule'],
            v['equal_upstream']['equal_rule_inputs_proposal_differs'],
            j.get('both', 0), j.get('only_' + a, 0), j.get('only_' + b, 0), j.get('neither', 0)))
    return '\n'.join(rows)


def stage_table(name, s):
    rows = ['| Пара | Равные предложения → разный допуск | Равный допуск → разное применение '
            '| Равное применение → разный итог 4 шагов / профиль фрагментов / норматив | Разное применение → разный итог 4 шагов |',
            '|---|---:|---:|---:|---:|']
    for key, v in s['pairs'].items():
        c = v['equal_upstream']
        rows.append('| %s | %d из %d | %d из %d | %d / %d / %d из %d | %d из %d |' % (
            key, c['equal_proposal_admitted_differs'], c['equal_proposal'],
            c['equal_admitted_applied_differs'], c['equal_admitted'],
            c['equal_applied_four_differs'], c['equal_applied_profile_differs'], c['equal_applied_norm_differs'],
            c['equal_applied'], c['different_applied_four_differs'], c['different_applied']))
    return '\n'.join(rows)


def horizon_table(r):
    h = r.get('horizon55_check')
    if not h:
        return '(сверка с horizon55.json не выполнялась)'
    rows = ['| Серия | Что сверено | Моё значение (без норматива, как horizon55) | Равно horizon55.json |',
            '|---|---|---|---|']
    for name, what, mine, ok in h['compared']:
        if not isinstance(mine, list):
            val = str(mine)
        elif '−' in what:
            val = '%s…%s' % (signed(mine[0]), signed(mine[1]))
        else:
            val = '%d…%d' % tuple(mine)
        rows.append('| %s | %s | %s | %s |' % (name, what, val, 'да' if ok else 'НЕТ'))
    return '\n'.join(rows)


def outcome79_table(r):
    o = r.get('outcome79_check')
    if not o:
        return '(сверка с выводом outcome79.py не выполнялась)'
    rows = ['| Политика | candidate | authorized | applied | done | strict | Равно outcome79.py |',
            '|---|---:|---:|---:|---:|---:|---|']
    for arm in RES:
        v = o['rows'].get(arm)
        if v is None or arm == 'linked':
            continue
        rows.append('| %s | %d | %d | %d | %d | %d | %s |' % (
            arm, v['candidate'], v['authorized'], v['applied'], v['done'], v['strict'], 'да' if o['equal'] else 'НЕТ'))
    return '\n'.join(rows)


def tables(r):
    out = []
    for name in ORDER:
        s = r['series'].get(name)
        if s is None:
            continue
        out.append('### %s — политики\n' % name)
        out.append(policy_table(name, s))
        out.append('\n### %s — пары политик (блоки из %d)\n' % (name, s['blocks']))
        out.append(pair_table(name, s))
        out.append('\n### %s — несовпадения при равенстве предыдущей стадии (задачи)\n' % name)
        out.append(stage_table(name, s))
        out.append('')
    return '\n'.join(out) + '\n'


# ------------------------------------------------------------------ подстановки

def lookup(r, path):
    head, _, rest = path.partition('.')
    full = ALIAS.get(head, head) + ('.' + rest if rest else '')
    node = r
    for part in full.split('.'):
        if isinstance(node, list):
            node = node[int(part)]
        elif isinstance(node, dict) and part in node:
            node = node[part]
        else:
            raise KeyError('нет пути в JSON: ' + path)
    return node


def signed(n):
    return '0' if n == 0 else ('+%d' % n if n > 0 else '\u2212%d' % -n)


def render_value(r, spec):
    fmt, _, path = spec.partition(':') if ':' in spec else ('', '', spec)
    value = lookup(r, path.strip())
    if fmt == 'ms':
        return ('%.1f' % (value / 1e6)).replace('.', ',')
    if fmt == 'ns':
        return '{:,}'.format(value).replace(',', ' ')
    if fmt == 'range':
        return '%d…%d' % tuple(value)
    if fmt == 'srange':
        return '%s…%s' % (signed(value[0]), signed(value[1]))
    if fmt:
        raise KeyError('неизвестный формат ' + fmt)
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise KeyError('не число и не строка: ' + path)
    return str(value)


BLOCKS = dict(SOURCES=sources_table, QUADRUPLES=quadruple_table, HORIZON55=horizon_table, OUTCOME79=outcome79_table)


def render(text, r):
    def sub(m):
        spec = m.group(1).strip()
        if spec in BLOCKS:
            return BLOCKS[spec](r)
        return render_value(r, spec)
    out = PLACEHOLDER.sub(sub, text)
    if '{{' in out or '}}' in out:
        raise KeyError('осталась неразрешённая подстановка')
    return out


def load_json(args):
    if not args.from_git:
        return json.loads(Path(args.json).read_bytes())
    here = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='tables_') as tmp:
        cmd = [sys.executable, '-I', '-X', 'utf8', '-B', str(here / 'outcomes_series.py'), '--out', tmp,
               '--from-git', args.from_git]
        if args.safe_directory:
            cmd.append('--safe-directory')
        if args.outcome79:
            cmd += ['--outcome79', args.outcome79]
        done = subprocess.run(cmd)
        if done.returncode:
            sys.exit(done.returncode)
        raw = (Path(tmp) / 'outcomes_series.json').read_bytes()
        if args.json_out:
            Path(args.json_out).write_bytes(raw)
        return json.loads(raw)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument('--json', help='готовый outcomes_series.json')
    src.add_argument('--from-git', metavar='REPO', help='сначала посчитать JSON из закреплённых коммитов')
    ap.add_argument('--safe-directory', action='store_true')
    ap.add_argument('--outcome79', help='вывод outcome79.py для сверки (только с --from-git)')
    ap.add_argument('--json-out', help='куда сохранить JSON, посчитанный в режиме --from-git')
    ap.add_argument('--document', nargs=2, metavar=('HEAD', 'TAIL'),
                    help='собрать документ: HEAD + таблицы + TAIL с подстановками')
    ap.add_argument('--out', help='файл вывода (иначе stdout)')
    args = ap.parse_args(argv)
    r = load_json(args)
    text = tables(r)
    if args.document:
        head, tail = (Path(p).read_text(encoding='utf-8') for p in args.document)
        text = render(head, r) + text + render(tail, r)
    if args.out:
        Path(args.out).write_bytes(text.encode('utf-8'))
    else:
        sys.stdout.buffer.write(text.encode('utf-8'))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyError as exc:
        print('ОШИБКА:', exc, file=sys.stderr)
        sys.exit(1)
