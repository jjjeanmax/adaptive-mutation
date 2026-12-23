"""One teaching chain for a common task, taken from an existing archive (message 01, item 3).

Reads the third closed-loop pilot (A/closed_loop/reservation/observed) through the
read-only adapter and prints, for one block and one policy, the records of the task
with an additional goal and of the paired regular task: assignment, ready estimate,
choice, constraint check, admission and application at the service, confirmation,
client observations, receipts at the separate recipient, derived episode outcome.
For every stage it shows who wrote the record, which of the six time stamps exist and
on which clock, and which identifiers are absent.

Evidence kind: recount of old logs. Nothing is measured and nothing is written into
the archive. All objects in the archive are fictional.

Usage (from analyses/claude_validation):
    python -B -m common.chain_example                 # Markdown to stdout
    python -B -m common.chain_example --write         # also writes common/CHAIN_EXAMPLE.md
    python -B -m common.chain_example --policy phase --block 2
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.dont_write_bytecode = True

from .adapters import closed_loop as CL  # noqa: E402

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ARCHIVE = ROOT / 'analyses' / 'article_chain_20261221' / 'closed_loop' / 'reservation' / 'observed'
STAMPS = ('event', 'arrival', 'computed', 'accepted', 'applied', 'confirmed')
ABSENT_RU = {
    'decision_version': 'идентификатор и версия решения не записываются; решение адресуется идентификатором операции',
    'resource_id': 'у экземпляра службы эпизода (порт и путь) нет идентификатора',
}
KEEP = {
    'assignment': ('policy', 'condition', 'extra_goal', 'planned_version_change',
                   'reference_role_not_available_to_controller'),
    'estimate': ('phases', 'mechanism', 'reason', 'valid'),
    'choice': ('candidate_action', 'policy'),
    'constraint_check': ('candidate_action', 'permitted_action', 'reason'),
    'admission': ('requested_action', 'requested_task_version', 'applied_action', 'age_ns', 'checks',
                  'port_changed', 'route_changed'),
    'confirmation': ('reply_applied',),
    'client_observation': ('slot', 'task_status', 'work_status'),
    'receiver_outcome': ('record_kind', 'slot', 'fragments', 'complete', 'work_ok'),
    'episode_outcome': ('background_requests_ok', 'background_requests_recorded', 'extra_goal', 'policy'),
}


def episodes(records):
    by_episode = defaultdict(list)
    for r in records:
        by_episode[r['ids']['episode_id']].append(r)
    return by_episode


def schedule(archive):
    """Rows of the source schedule, row position = episode (hidden from the estimator; used here only to pair tasks)."""
    with (Path(archive) / 'truth.jsonl').open(encoding='utf-8') as f:
        return {n: json.loads(line) for n, line in enumerate(f) if line.strip()}


def conditions(archive):
    """Planned condition of every episode (field `case` of the source schedule)."""
    return {n: row.get('case') for n, row in schedule(archive).items()}


def plan_difference(rows, first, second):
    """Plan factors that differ between two episodes, apart from the goal itself and the object identifiers."""
    a, b = rows[first], rows[second]
    skip = {'identity', 'extra', 'reference', 'expected', 'grant', 'distorted'}
    diff = sorted(k for k in set(a) | set(b) if k not in skip and k != 'job' and a.get(k) != b.get(k))
    ja, jb = a.get('job') or {}, b.get('job') or {}
    diff += sorted('job.' + k for k in set(ja) | set(jb) if k != 'target' and ja.get(k) != jb.get(k))
    return diff


def pick(by_episode, policy, block, case_of):
    """The planned pair (task with an additional goal, regular task): same block, same condition, one policy."""
    found, case = {}, None
    for ep, rows in sorted(by_episode.items()):
        a = next(r for r in rows if r['kind'] == 'assignment')
        if a['payload']['policy'] != policy or a['ids']['block_id'] != block:
            continue
        if case is None:
            o = next(r for r in rows if r['kind'] == 'episode_outcome')['outcomes']
            if not (a['payload']['extra_goal'] and o.get('change_applied') == 'yes' and o.get('goal_reached') == 'no'):
                continue
            case = case_of.get(ep)
        if case_of.get(ep) == case:
            found.setdefault(bool(a['payload']['extra_goal']), ep)
    if case is not None:
        # the regular task of the pair may precede the task with the goal in the schedule
        for ep, rows in sorted(by_episode.items()):
            a = next(r for r in rows if r['kind'] == 'assignment')
            if (a['payload']['policy'] == policy and a['ids']['block_id'] == block
                    and case_of.get(ep) == case):
                found.setdefault(bool(a['payload']['extra_goal']), ep)
    return found, case


def default_block(by_episode, policy):
    """First block where the change was applied to the task with an additional goal and the goal was not reached."""
    for ep, rows in sorted(by_episode.items()):
        a = next(r for r in rows if r['kind'] == 'assignment')
        o = next(r for r in rows if r['kind'] == 'episode_outcome')['outcomes']
        if (a['payload']['policy'] == policy and a['payload']['extra_goal']
                and o.get('change_applied') == 'yes' and o.get('goal_reached') == 'no'):
            return a['ids']['block_id']
    raise SystemExit('no such block for policy %r' % policy)


def stamps(record):
    cells = []
    for name in STAMPS:
        t = record['times'].get(name)
        cells.append('%s@%s' % (name, t['clock'].split(':')[0]) if t else None)
    return ', '.join(c for c in cells if c) or 'none'


def brief(record):
    keys = KEEP.get(record['kind'], ())
    body = {k: record['payload'][k] for k in keys if k in record['payload']}
    if record.get('outcomes'):
        body['outcomes'] = record['outcomes']
    if record.get('coverage'):
        body['coverage'] = record['coverage']
    if record.get('versions'):
        body['versions'] = record['versions']
    return json.dumps(body, ensure_ascii=False, sort_keys=True)


def render(records, policy, block, plan_rows):
    by_episode = episodes(records)
    if block is None:
        block = default_block(by_episode, policy)
    case_of = {n: row.get('case') for n, row in plan_rows.items()}
    pair, case = pick(by_episode, policy, block, case_of)
    if True in pair and False in pair:
        diff = plan_difference(plan_rows, pair[True], pair[False])
        same = ('остальные факторы плана у двух задач одинаковы' if not diff
                else 'факторы плана различаются: ' + ', '.join('`%s`' % d for d in diff))
    else:
        same = 'парная задача не найдена'
    lines = ['# Одна учебная цепочка по общей задаче', '',
             'Создано программой `chain_example.py`; вид свидетельства — пересчёт старых журналов. '
             'Архив: третий пилот замкнутого контура `A/closed_loop/reservation/observed` '
             '(все объекты вымышленные). Политика `%s`, плановый блок `%s` (номер блока и условие `%s`): две задачи одной пары '
             '(с дополнительной учебной целью и штатная); %s (сверено по расписанию источника `truth.jsonl`).'
             % (policy, block, case, same), '']
    absent = None
    for extra, title in ((True, 'Задача с дополнительной учебной целью'), (False, 'Парная штатная задача того же блока')):
        ep = pair.get(extra)
        if ep is None:
            lines += ['## %s' % title, '', 'В блоке нет такой задачи.', '']
            continue
        rows = by_episode[ep]
        ids = rows[0]['ids']
        absent = rows[0].get('ids_absent') or {}
        lines += ['## %s' % title, '',
                  'Идентификаторы: серия `%s`, блок `%s`, эпизод %s, сеанс `%s`, задача `%s`, операция `%s`.'
                  % (ids['series_id'], ids['block_id'], ids['episode_id'], ids['session_id'], ids['task_id'],
                     ids['operation_id']), '',
                  '| № | Вид записи | Кто записал | Отметки времени (момент@часы) | Содержание | Первичная строка |',
                  '|---:|---|---|---|---|---|']
        for n, r in enumerate(rows, 1):
            lines.append('| %d | `%s` | %s | %s | `%s` | `%s` |' % (
                n, r['kind'], r['source']['writer'], stamps(r), brief(r).replace('|', '\\|'),
                r['origin']['locator']))
        lines.append('')
    lines += ['## Где цепочка разорвана', '']
    for key, why in sorted((absent or {}).items()):
        lines.append('- `%s` отсутствует: %s.' % (key, ABSENT_RU.get(key, why)))
    lines += [
        '- Отметки `accepted` нет ни в одной записи: приём команды исполнителем и применение изменения '
        'отмечены одной отметкой, поставленной после изменения и его проверок.',
        '- Объявленной привязки часов источника, службы, получателя и координатора в записях нет. '
        'Смещение выводится только косвенно: каждая строка `calls.jsonl` заключает отметку гостевого узла '
        'между отправкой запроса и приходом ответа у координатора (точность порядка 1 мс; расчёт и оговорки — '
        'в `../article5/CLAIMS.md`, строка о часах).',
        '- Оценка в этом архиве выдана функцией закрытой модели внутри координатора, версии оценивателя в записи нет.',
        '- Четырёх прогнозов статьи 4 (новые ошибки, p95, процессор, готовность) в цепочке нет: в серии есть '
        'только один прогноз задержки фонового запроса. Окончательный допуск статьи 5 (проверка версий '
        'прочитанных фактов у исполнителя) в ней не исполнялся.',
        '- Строка получателя не является независимым наблюдением исхода: координатор сам передаёт получателю '
        'ответ службы на очередной шаг (`reservation/run.py`, цикл по `slot`; README серии, п. 1: '
        '«Получатель доверяет переданным координатором данным»).',
        '- Недостижение цели в первой задаче — следствие бюджета в четыре такта на три фрагмента: после смены '
        'клиент потратил два такта (отказ `410` и обновление `renewed`) и к четвёртому такту доставил два '
        'фрагмента из трёх. Срок 3 с при этом не истёк. Это задержка на два такта при запасе в один такт, '
        'а не предотвращённый исход.',
        '- Участники заданы программой и расписанием источника; автономного нарушителя нет; политику эпизода '
        'координатор получает от источника вместе с поручением.',
        '']
    return '\n'.join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--policy', default='linked')
    p.add_argument('--block', default=None, help='planned block, for example 2/steady')
    p.add_argument('--archive', default=str(ARCHIVE))
    p.add_argument('--write', action='store_true')
    args = p.parse_args(argv)
    text = render(CL.read(Path(args.archive)), args.policy, args.block, schedule(args.archive))
    if args.write:
        (HERE / 'CHAIN_EXAMPLE.md').write_text(text, encoding='utf-8', newline='\n')
    sys.stdout.write(text)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
