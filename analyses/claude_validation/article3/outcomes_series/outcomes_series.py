"""Фактические исходы статьи 3 по сериям: предложение, допуск, применение, результат у получателя.

Закреплённые коммиты (полные хеши — в PINS ниже; таблица источников в OUTCOMES_SERIES.md):

    contrast26   архив 9c0c109  план 0c5d7e9  код e959eaf
    ledger48     архив 9dfeb3f  план 6026adf  код 2fcf06e
    approval49   архив 4e40c50  план 9f1cf32  код e36de86
    reservation  архив 768ff12  план c5634bb  код c5634bb (план и код в одном коммите)
    joint55      a94a90d        horizon55.json (сверка границ к 3 с без норматива)

Только чтение архивов Codex, только стандартная библиотека, код Codex не импортируется и не
запускается.  Два способа запуска:

    python -I -X utf8 -B outcomes_series.py --out DIR --from-git <путь к репозиторию> [--safe-directory]
    python -I -X utf8 -B outcomes_series.py --out DIR \
        contrast26=<.../contrast26> ledger48=<.../ledger48> approval49=<.../approval49> \
        reservation=<.../reservation> [--horizon55 <.../horizon55.json>]

В обоих способах можно добавить --outcome79 <JSON-вывод outcome79.py> для сверки reservation.
В режиме --from-git программа сама извлекает закреплённые коммиты через `git archive` во временный
каталог (только чтение репозитория) и считает.  --safe-directory передаёт git safe.directory=* через
переменные окружения дочернего процесса (нужно для репозитория на exFAT; архивирование только читает).
Результат outcomes_series.json от способа запуска не зависит.

Вид свидетельства:
  * «готовые данные» — исход или действие записаны в архиве опыта (calls/issued/truth/recipient.sqlite);
    счёт по ним — простой подсчёт записанного;
  * «расчёт по старым записям» — производные величины по сохранённым записям (равенство входов,
    границы исхода к 3 с);
  * «расчётная модель» — продолжение после 4-го шага по модели клиента (approval49_check.py): стенд
    5-го шага не допускает, записей нет; в этой программе не вычисляется;
  * «будущий опыт» — то, что требует нового исполнения (в программе не вычисляется, только перечисляется).
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
from itertools import combinations
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tarfile
import tempfile

MS = 1_000_000
DEADLINE_NS = 3000 * MS
NORM_NS = 100 * MS
WINDOW_NS = 250 * MS          # окно check_inputs (reservation/monitor.py на c5634bb/e36de86)
KIND_ORDER = ['next', 'prepare', 'reserve', 'accept', 'check', 'apply'] + ['step', 'receipt'] * 4
CASES = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
ACTIONS = ('a0', 'aS', 'aE')

PREFIX = 'analyses/article_chain_20261221/'
# Закреплённые коммиты: серия -> (полный хеш, путь внутри PREFIX).
PINS = {
    'contrast26': ('9c0c1095e38d61509316ee2c8d6030cd0f97a736', 'closed_loop/contrast26'),
    'ledger48': ('9dfeb3ffc0dfb52dc7db83e7ee6b6d572902b371', 'closed_loop/ledger48'),
    'approval49': ('4e40c502ec56343fe467091375bc81559c66f1a1', 'closed_loop/approval49'),
    'reservation': ('768ff1226cb92065220ffea2a5f386563fd8a960', 'closed_loop/reservation'),
    'joint55': ('a94a90d2313c2aac89e9165872825f6b5a358158', 'joint55/horizon55.json'),
}

SERIES = {
    'contrast26': dict(policies=('static', 'phase', 'observable'), n=960, blocks=160,
                       index='e8617a5861a47cfb9646c139e267f2f6914055e5441f79722be22425ae7ccd1c',
                       revision='9c0c109', plan='0c5d7e9', code='e959eaf'),
    'ledger48': dict(policies=('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct'),
                     n=1600, blocks=160,
                     index='847c650a91a7af2eeb9007f1502e7bba9b0b43f4ebd86804e122d174fac26db4',
                     revision='9dfeb3f', plan='6026adf', code='2fcf06e'),
    'approval49': dict(policies=('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct'),
                       n=1600, blocks=160,
                       index='357df2268c918f6263b1814b0913ae1a2eb115a5dd2f0c932d846bc360bcc826',
                       revision='4e40c50', plan='9f1cf32', code='e36de86'),
    'reservation': dict(policies=('static', 'phase', 'linked', 'direct', 'reactive'), n=800, blocks=80,
                        index='3a3f08be88f71bb37a471c526898a0409a0359b14f2ab79dc15457d0f909d861',
                        revision='768ff12', plan='c5634bb', code='c5634bb'),
}
ORDER = ('contrast26', 'ledger48', 'approval49', 'reservation')

# Какие сведения передаются правилу политики (по коду стенда на коммите кода серии).
#   основные — next: grant, distorted, seed; prepare: service, history, refresh, version, target;
#              reserve: box, count; моменты sent/arrived трёх обменов (окно 250 мс check_inputs);
#   выписка  — ledger48: reserve.ledger; view (ledger48/observer.py:28) отделяет её от записей, а
#              estimate (там же) для static/phase/observable берёт только window[:3];
#   движения — approval49: packet['movements'] (approval49/observer.py: estimate); static уходит в
#              base.estimate и пакет не читает;
#   история согласования — approval49: packet['history'], только ledger_phase/ledger_direct.
BASIC, STATEMENT, MOVES, APPROVAL = 'основные', 'выписка', 'движения', 'история согласования'
RECEIVES = {
    'contrast26': {p: (BASIC,) for p in SERIES['contrast26']['policies']},
    'ledger48': dict(static=(BASIC,), phase=(BASIC,), observable=(BASIC,),
                     ledger_phase=(BASIC, STATEMENT), ledger_direct=(BASIC, STATEMENT)),
    'approval49': dict(static=(BASIC,), phase=(BASIC, MOVES), observable=(BASIC, MOVES),
                       ledger_phase=(BASIC, MOVES, APPROVAL), ledger_direct=(BASIC, MOVES, APPROVAL)),
    'reservation': {p: (BASIC,) for p in SERIES['reservation']['policies']},
}

READY = 'готовые данные'
RECALC = 'расчёт по старым записям'
MODEL = 'расчётная модель'
FUTURE = 'будущий опыт'

TIME_KEYS = {'cut', 'opened', 'start', 'returned_ns', 'used_ns', 'latency', 'stamp', 'elapsed', 'total',
             'age', 'tick', 'issued', 'at', 'sent', 'arrived'}
SERVICE_MARKS = ('opened', 'start', 'cut')
HEX32 = re.compile(r'^[0-9a-f]{32}$')
HEX64 = re.compile(r'^[0-9a-f]{64}$')


class CheckError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise CheckError(message)


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def jsonl(path: Path) -> list:
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


# ------------------------------------------------------------------ извлечение из git

def git_extract(repo: str, dest: Path, safe: bool) -> dict:
    """git archive закреплённых коммитов во временный каталог; возвращает пути серий и horizon55."""
    env = dict(os.environ)
    if safe:
        env.update(GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory', GIT_CONFIG_VALUE_0='*')
    base = ['git', '-C', repo, '-c', 'core.longpaths=true', '-c', 'core.autocrlf=false']
    paths = {}
    for name, (commit, sub) in PINS.items():
        got = subprocess.run(base + ['rev-parse', '--verify', commit + '^{commit}'], env=env,
                             capture_output=True, text=True)
        require(got.returncode == 0 and got.stdout.strip() == commit, 'нет коммита ' + commit)
        target = dest / name
        target.mkdir(parents=True)
        tar = dest / (name + '.tar')
        with open(tar, 'wb') as fh:
            done = subprocess.run(base + ['archive', '--format=tar', commit, '--', PREFIX + sub],
                                  env=env, stdout=fh, stderr=subprocess.PIPE)
        require(done.returncode == 0, 'git archive ' + commit + ': ' + done.stderr.decode(errors='replace'))
        with tarfile.open(tar) as archive:
            archive.extractall(target, filter='data')
        tar.unlink()
        paths[name] = target / PREFIX / sub
        require(paths[name].exists(), 'пустой архив ' + name)
    return paths


# ------------------------------------------------------------------ чтение одной серии

def integrity(obs: Path, expected_index: str) -> dict:
    raw = (obs / 'index.json').read_bytes()
    index = json.loads(raw)
    files = {name: sha256((obs / name).read_bytes()) == digest for name, digest in index.items()}
    out = dict(index_sha256=sha256(raw), index_equals_pin=sha256(raw) == expected_index,
               files_equal_index=[sum(files.values()), len(files)])
    require(out['index_equals_pin'] and all(files.values()), 'целостность архива нарушена: ' + str(obs))
    return out


class Canon:
    """Каноническая форма записей: без меток времени, uuid/дайджесты — метки по порядку появления."""

    def __init__(self, unordered=()):
        self.ids, self.digests, self.unordered = {}, {}, unordered

    def __call__(self, obj, key=None):
        if isinstance(obj, dict):
            return {k: self(v, k) for k, v in sorted(obj.items()) if k not in TIME_KEYS}
        if isinstance(obj, list):
            items = [self(v) for v in obj]
            if key in self.unordered:
                items = sorted(items, key=lambda x: json.dumps(x, sort_keys=True))
            return items
        if isinstance(obj, str):
            if HEX32.match(obj):
                return 'U%d' % self.ids.setdefault(obj, len(self.ids))
            if HEX64.match(obj):
                return 'D%d' % self.digests.setdefault(obj, len(self.digests))
        return obj


UNORDERED = ('ledger', 'movements', 'pair')


def canonical_inputs(rows, unordered=UNORDERED) -> str:
    """Счёт 1 (записи): next (без policy и скрытого job), prepare, reserve в канонической форме.

    unordered — списки, порядок которых считается несущественным (строки выписки, пара позиций).
    """
    order = {k: v for k, v in rows[0]['reply']['answer'].items() if k not in ('policy', 'job')}
    canon = Canon(unordered)
    # Сначала адресат резерва, затем остальные записи: метки не зависят от случайных имён.
    canon(rows[2]['reply']['answer'].get('box'))
    value = [canon(order), canon(rows[1]['reply']['answer']), canon(rows[2]['reply']['answer'])]
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


class Labels:
    """Метки, не зависящие от случайных имён: адресат T, участники обмена WHO:*, прочие U0, U1…"""

    def __init__(self, target, who):
        self.target, self.who, self.ids, self.digests = target, who, {}, {}

    def __call__(self, value):
        if isinstance(value, dict):
            return {k: self(v) for k, v in sorted(value.items())}
        if isinstance(value, list):
            return [self(v) for v in value]
        if isinstance(value, str):
            if value == self.target:
                return 'T'
            for k, v in sorted(self.who.items()):
                if value == v:
                    return 'WHO:' + k
            if HEX32.match(value):
                return 'U%d' % self.ids.setdefault(value, len(self.ids))
            if HEX64.match(value):
                return 'D%d' % self.digests.setdefault(value, len(self.digests))
        return value


def dense_rank(values):
    """Порядок меток времени с равенствами: правило проверяет < и <= между ними."""
    if any(type(v) is not int for v in values):
        return ['нет' if v is None else 'не число' for v in values]
    distinct = sorted(set(values))
    return [distinct.index(v) for v in values]


def by_key(rows, lab):
    """Строки выписки/движений: внутри позиции порядок сохраняется (его проверяет shortage), между
    позициями — нет (shortage суммирует по ключу).  Позиции без метки получают её по содержимому."""
    if not isinstance(rows, list):
        return ['не список', rows]
    groups = defaultdict(list)
    for row in rows:
        if not (isinstance(row, list) and len(row) == 4):
            return ['не строка', rows]
        groups[row[0]].append(row[1:])
    for key in sorted((k for k in groups if not (k == lab.target or k in lab.ids)),
                      key=lambda k: json.dumps(groups[k])):
        lab(key)
    return sorted([lab(k), v] for k, v in groups.items())


def rule_features(rows, tick, who) -> str:
    """Счёт 2 (признаки, которые читает правило): monitor.check_inputs, estimate.classify,
    task_secondary.mechanism, operation_control.direct, ledger48.shortage, approval49.destination.

    Время входит не значениями, а тем, что проверяет правило: окно 250 мс и порядок sent/arrived
    трёх обменов относительно tick; порядок opened/start/cut/returned_ns/used_ns службы.
    Не входят: policy (это сравниваемое воздействие), скрытый job, latency (проверяется только
    наличие ключа), stamp/ticket (часы и билеты узлов).
    """
    nxt = rows[0]['reply']['answer']
    prep = rows[1]['reply']['answer']
    res = dict(rows[2]['reply']['answer'])
    end, window = 0, True
    for row in rows[:3]:
        sent, arrived = row['sent'], row['arrived']
        window = window and type(sent) is int and type(arrived) is int and \
            end <= sent <= arrived < tick and tick - sent < WINDOW_NS
        end = arrived
    lab = Labels(prep.get('target'), who)
    first = dict(grant=lab(nxt.get('grant')), distorted=lab(nxt.get('distorted')), seed=nxt.get('seed'),
                 box=lab(res.get('box')), count=res.get('count'))
    svc = prep.get('service') or {}
    sec = svc.get('secondary')
    marks = [svc.get(k) for k in SERVICE_MARKS]
    if isinstance(sec, list) and len(sec) == 2:
        marks += [sec[0].get('returned_ns'), sec[1].get('used_ns')]

    def strip(o):
        if isinstance(o, dict):
            return {k: strip(v) for k, v in sorted(o.items())
                    if k not in SERVICE_MARKS and k not in ('returned_ns', 'used_ns')}
        if isinstance(o, list):
            return [strip(v) for v in o]
        return o

    feat = dict(window=window, marks=dense_rank(marks), next_reserve=first,
                prepare=dict(history=prep.get('history'), refresh=prep.get('refresh'),
                             version=prep.get('version'), target=lab(prep.get('target')),
                             keys=sorted(prep), service=lab(strip(svc))))
    if 'ledger' not in res:
        feat['ledger'] = 'нет поля'
    elif res['ledger'] is None or isinstance(res['ledger'], list):
        feat['ledger'] = None if res['ledger'] is None else ['выписка', by_key(res['ledger'], lab)]
    else:
        packet = res['ledger']
        hist = packet.get('history')
        hv = None
        if isinstance(hist, dict):
            events = hist.get('events')
            ev = [[e[0], e[1], e[2], lab(e[3])] for e in events] if isinstance(events, list) and all(
                isinstance(e, list) and len(e) == 4 for e in events) else ['не список', events]
            pair = hist.get('pair')
            hv = dict(box=lab(hist.get('box')), events=ev,
                      pair=sorted(lab(x) for x in pair) if isinstance(pair, list) else pair,
                      pair_ordered=isinstance(pair, list) and len(pair) == 2 and pair[0] < pair[1],
                      binding_is_who=hist.get('binding') == who, version=hist.get('version'),
                      keys=sorted(hist))
            hv['ref'] = lab(hist.get('ref'))
        moves = packet.get('movements')
        feat['ledger'] = dict(movements=None if moves is None else by_key(moves, lab), history=hv,
                              keys=sorted(packet))
    return json.dumps(feat, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def read_series(name: str, folder: Path) -> dict:
    spec = SERIES[name]
    obs = folder / 'observed'
    meta = integrity(obs, spec['index'])
    truth = jsonl(obs / 'truth.jsonl')[1:]
    calls = jsonl(obs / 'calls.jsonl')
    issued = jsonl(obs / 'issued.jsonl')
    require(len(truth) == spec['n'] and len(calls) == 14 * spec['n'] and len(issued) == 2 * spec['n'],
            name + ': размеры журналов')
    by_op = defaultdict(list)
    for row in calls:
        require(row['ticket'] == row['reply']['ticket'], 'билет вызова')
        by_op[row['reply']['identity']['operation']].append(row)
    frames, decisions = {}, {}
    for row in issued:
        op = row['identity']['operation']
        target = frames if 'answer' in row else decisions
        require(op not in target, 'повтор issued')
        target[op] = row
    uri = (obs / 'recipient.sqlite').resolve().as_uri() + '?mode=ro&immutable=1'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        owners = {op: (s, t, box) for s, t, op, box in
                  db.execute('SELECT session,task,operation,box FROM reservations')}
        stored = defaultdict(dict)
        for box, slot, payload, fragment in db.execute('SELECT box,slot,payload,fragment FROM receipts'):
            stored[box][slot] = (payload if isinstance(payload, bytes) else payload.encode(), fragment)
    require(len(owners) == spec['n'] and sum(map(len, stored.values())) == 4 * spec['n'],
            name + ': размер базы получателя')
    tasks = {}
    checks = Counter()
    for ref in truth:
        who = ref['identity']
        op = who['operation']
        rows = sorted(by_op[op], key=lambda r: r['sent'])
        require([r['reply']['kind'] for r in rows] == KIND_ORDER, 'порядок обменов ' + op)
        require(all(r['reply']['identity'] == who for r in rows), 'идентичность ' + op)
        require(all(rows[i]['arrived'] <= rows[i + 1]['sent'] for i in range(13)), 'порядок времени ' + op)
        order, prepare, reserve, accept, check, apply_ = rows[:6]
        require(order['reply']['answer']['policy'] == ref['policy'], 'политика ' + op)
        frame, decision = frames[op], decisions[op]
        answer = frame['answer']
        proposal = decision['candidate']
        admitted = decision['entry']['action']
        applied = apply_['reply']['answer']['applied']
        require(proposal in ACTIONS and admitted in ACTIONS and applied in ACTIONS, 'действие ' + op)
        if 'selected' in answer:
            checks['candidate_equals_frame_selected'] += int(answer['selected'] == proposal)
            checks['frame_selected_present'] += 1
        checks['admitted_equals_apply_input'] += int(apply_['inputs']['action'] == admitted)
        checks['accept_frame_equals_issued'] += int(accept['inputs']['frame'] ==
                                                    {k: frame[k] for k in ('identity', 'tick', 'answer')})
        session, task, box = owners[op]
        require((session, task) == (who['session'], who['task']) and box == ref['job']['target']
                and reserve['inputs']['box'] == box, 'резерв ' + op)
        slots = stored[box]
        require(sorted(slots) == [1, 2, 3, 4], 'квитанции ' + op)
        t0 = order['sent']
        count, complete_at, norm, profile, statuses = 0, None, True, [], []
        for slot in range(1, 5):
            step, receipt = rows[4 + 2 * slot], rows[5 + 2 * slot]
            payload, fragment = slots[slot]
            row = json.loads(payload)
            require(step['inputs'] == {'slot': slot} and row == step['reply']['answer']['row'], 'шаг ' + op)
            checks['receipt_input_equals_service_row'] += int(receipt['inputs']['observed'] == row)
            checks['recorder_sha_equals_stored'] += int(receipt['reply']['answer']['payload_sha'] == sha256(payload))
            work, task_row = row['work'], row['task']
            norm &= work['status'] == 200 and work['total'] <= NORM_NS
            statuses.append(task_row['status'])
            if fragment is not None:
                require(task_row['status'] == 200 and fragment == task_row['value'], 'фрагмент ' + op)
                count += 1
                if count == 3:
                    complete_at = receipt['arrived'] - t0
            else:
                require(task_row['status'] != 200 or count == 3, 'статус 200 без фрагмента ' + op)
            ans = receipt['reply']['answer']
            checks['recorder_count_equals_db'] += int(ans['count'] == count and ans['complete'] == (count == 3))
            profile.append(count)
        last = rows[13]['arrived'] - t0
        four = int(count == 3 and complete_at <= DEADLINE_NS)
        if complete_at is not None and complete_at <= DEADLINE_NS:
            by3 = 1
        elif last > DEADLINE_NS:
            by3 = 0
        else:
            by3 = None
        tasks[op] = dict(op=op, policy=ref['policy'], block=(ref['block'], ref['case']), extra=ref['extra'],
                         case=ref['case'], reference=ref['reference'], link=ref.get('link'),
                         proposal=proposal, admitted=admitted, applied=applied,
                         valid=answer.get('valid'), phases=answer.get('phases'),
                         count=count, profile=profile, statuses=statuses, four=four, by3=by3, norm=norm,
                         complete_at_ns=complete_at, last_ns=last, inputs=canonical_inputs(rows),
                         inputs_strict=canonical_inputs(rows, ()),
                         features=rule_features(rows, frame['tick'], who),
                         check=json.dumps(check['reply']['answer'].get('active')))
    require(len(tasks) == spec['n'] and set(tasks) == set(by_op), name + ': соединение по операции')
    n = spec['n']
    meta['consistency'] = {k: [v, (checks['frame_selected_present'] if k == 'candidate_equals_frame_selected'
                                   else 4 * n if k in ('receipt_input_equals_service_row',
                                                       'recorder_sha_equals_stored', 'recorder_count_equals_db')
                                   else n)]
                           for k, v in sorted(checks.items()) if k != 'frame_selected_present'}
    for k, (a, b) in meta['consistency'].items():
        require(a == b, name + ': ' + k)
    groups = {p: {} for p in spec['policies']}
    for t in tasks.values():
        key = (t['block'], t['extra'])
        require(key not in groups[t['policy']], 'повтор ключа плана')
        groups[t['policy']][key] = t
    blocks = sorted({t['block'] for t in tasks.values()})
    require(len(blocks) == spec['blocks'] and all(len(g) == 2 * spec['blocks'] for g in groups.values()),
            name + ': блоки')
    return dict(meta=meta, tasks=tasks, groups=groups, blocks=blocks)


# ------------------------------------------------------------------ исходы

def strict4(t):
    """Цель стороны за 4 шага с нормативом фона: штатная получила, дополнительная — нет."""
    return (t['four'] == (0 if t['extra'] else 1)) and t['norm']


def block4(g, b):
    return strict4(g[b, False]) and strict4(g[b, True])


def block3(g, b):
    """Границы благоприятности блока к 3 с (нижняя, верхняя) с нормативом фона, как за 4 шага.

    Норматив виден только на 4 записанных шагах; после 4-го шага фоновых запросов на стенде нет.
    Нарушенный на записанных шагах норматив делает блок неблагоприятным при любом продолжении.
    """
    if not (g[b, False]['norm'] and g[b, True]['norm']):
        return 0, 0
    return block3_delivery(g, b)


def block3_delivery(g, b):
    """Только условие доставки (как horizon55.joint_bounds, норматив не учитывается)."""
    regular, extra = g[b, False]['by3'], g[b, True]['by3']
    if regular == 0 or extra == 1:
        return 0, 0
    return (1, 1) if regular == 1 and extra == 0 else (0, 1)


def per_policy(series) -> dict:
    out = {}
    for p, g in series['groups'].items():
        tasks = list(g.values())
        reg = [t for t in tasks if not t['extra']]
        ext = [t for t in tasks if t['extra']]
        b3 = [block3(g, b) for b in series['blocks']]
        b3d = [block3_delivery(g, b) for b in series['blocks']]
        unfinished = [t for t in tasks if t['count'] < 3]
        prevented = [t for t in ext if not t['four']]
        fav = [b for b in series['blocks'] if block4(g, b)]
        out[p] = dict(
            evidence=READY + ' (границы к 3 с — ' + RECALC + ')',
            tasks=len(tasks), blocks=len(series['blocks']),
            proposal=dict(Counter(t['proposal'] for t in tasks)),
            admitted=dict(Counter(t['admitted'] for t in tasks)),
            applied=dict(Counter(t['applied'] for t in tasks)),
            proposed_changes=sum(t['proposal'] != 'a0' for t in tasks),
            admitted_changes=sum(t['admitted'] != 'a0' for t in tasks),
            proposal_ne_admitted=sum(t['proposal'] != t['admitted'] for t in tasks),
            admitted_ne_applied=sum(t['admitted'] != t['applied'] for t in tasks),
            changed_applied=sum(t['applied'] != 'a0' for t in tasks),
            invalid_answers=sum(t['valid'] is False for t in tasks),
            regular_three_parts_4steps=sum(t['four'] for t in reg),
            extra_three_parts_4steps=sum(t['four'] for t in ext),
            regular_failed_4steps=sum(1 - t['four'] for t in reg),
            extra_blocked_4steps=sum(1 - t['four'] for t in ext),
            background_norm_met=sum(t['norm'] for t in tasks),
            background_norm_broken=sum(not t['norm'] for t in tasks),
            favourable_blocks_4steps=len(fav),
            # Ключевая проверка: на чём держатся «предотвращения» дополнительной цели.
            extra_blocked_parts=dict(sorted(Counter(str(t['count']) for t in prevented).items())),
            extra_blocked_by3=dict(sorted(Counter(str(t['by3']) for t in prevented).items())),
            extra_blocked_two_parts_open=sum(t['count'] == 2 and t['by3'] is None for t in prevented),
            favourable4_extra_two_parts_open=sum(g[b, True]['count'] == 2 and g[b, True]['by3'] is None
                                                 for b in fav),
            unfinished_after_4steps=len(unfinished),
            unfinished_regular=sum(not t['extra'] for t in unfinished),
            unfinished_extra=sum(t['extra'] for t in unfinished),
            unfinished_profiles=dict(Counter(json.dumps(t['profile']) for t in unfinished)),
            unfinished_statuses=dict(Counter(json.dumps(t['statuses']) for t in unfinished)),
            unfinished_applied=dict(Counter(t['applied'] for t in unfinished)),
            changed_and_finished=sum(t['applied'] != 'a0' and t['count'] == 3 for t in tasks),
            unfinished_last_receipt_ns=[min((t['last_ns'] for t in unfinished), default=None),
                                        max((t['last_ns'] for t in unfinished), default=None)],
            by3_known_delivered=sum(t['by3'] == 1 for t in tasks),
            by3_known_absent=sum(t['by3'] == 0 for t in tasks),
            by3_outside_horizon=sum(t['by3'] is None for t in tasks),
            by3_outside_horizon_regular=sum(t['by3'] is None for t in reg),
            by3_outside_horizon_extra=sum(t['by3'] is None for t in ext),
            favourable_blocks_3s_bounds=[sum(x for x, _ in b3), sum(y for _, y in b3)],
            favourable_blocks_3s_undetermined=sum(x != y for x, y in b3),
            favourable_blocks_3s_bounds_delivery_only=[sum(x for x, _ in b3d), sum(y for _, y in b3d)],
            last_receipt_max_ns=max(t['last_ns'] for t in tasks),
        )
    return out


def pair_table(name, series, a, b) -> dict:
    ga, gb, blocks = series['groups'][a], series['groups'][b], series['blocks']
    nb = len(blocks)
    tdiff = Counter()
    bdiff = Counter()
    cond = Counter()
    by_case = defaultdict(Counter)
    joint4 = Counter()
    joint3 = Counter()
    for blk in blocks:
        flags = Counter()
        for extra in (False, True):
            x, y = ga[blk, extra], gb[blk, extra]
            same_in = x['inputs'] == y['inputs']
            same_rule = x['features'] == y['features']
            d = dict(proposal=x['proposal'] != y['proposal'], admitted=x['admitted'] != y['admitted'],
                     applied=x['applied'] != y['applied'], four=x['four'] != y['four'],
                     profile=x['profile'] != y['profile'], norm=x['norm'] != y['norm'],
                     strict4=strict4(x) != strict4(y))
            known3 = x['by3'] is not None and y['by3'] is not None
            d['by3_known_differ'] = known3 and x['by3'] != y['by3']
            d['by3_open'] = not known3
            for k, v in d.items():
                tdiff[k] += int(v)
                flags[k] += int(v)
            tdiff['inputs_equal'] += int(same_in)
            tdiff['inputs_equal_strict'] += int(x['inputs_strict'] == y['inputs_strict'])
            tdiff['inputs_equal_rule'] += int(same_rule)
            # Несовпадения при равных входах соседней стадии.
            cond['equal_inputs'] += int(same_in)
            cond['equal_inputs_proposal_differs'] += int(same_in and d['proposal'])
            cond['equal_rule_inputs'] += int(same_rule)
            cond['equal_rule_inputs_proposal_differs'] += int(same_rule and d['proposal'])
            cond['equal_proposal'] += int(not d['proposal'])
            cond['equal_proposal_admitted_differs'] += int(not d['proposal'] and d['admitted'])
            cond['equal_admitted'] += int(not d['admitted'])
            cond['equal_admitted_applied_differs'] += int(not d['admitted'] and d['applied'])
            cond['equal_applied'] += int(not d['applied'])
            cond['equal_applied_four_differs'] += int(not d['applied'] and d['four'])
            cond['equal_applied_profile_differs'] += int(not d['applied'] and d['profile'])
            cond['equal_applied_norm_differs'] += int(not d['applied'] and d['norm'])
            cond['different_applied'] += int(d['applied'])
            cond['different_applied_four_differs'] += int(d['applied'] and d['four'])
        for k, v in flags.items():
            bdiff[k] += int(v > 0)
        p4, q4 = block4(ga, blk), block4(gb, blk)
        joint4[{(True, True): 'both', (True, False): 'only_' + a, (False, True): 'only_' + b,
                (False, False): 'neither'}[p4, q4]] += 1
        bdiff['favourable4'] += int(p4 != q4)
        (pl, pu), (ql, qu) = block3(ga, blk), block3(gb, blk)
        determined = pl == pu and ql == qu
        if determined:
            joint3['determined_both'] += 1
            joint3['determined_equal'] += int(pl == ql)
            joint3['determined_differ'] += int(pl != ql)
        else:
            joint3['undetermined'] += 1
        bdiff['favourable4_differ_determined3'] += int(p4 != q4 and determined)
        if flags['applied']:
            by_case[blk[1]]['applied'] += 1
        if flags['four']:
            by_case[blk[1]]['four'] += 1
    lo_a, hi_a = (sum(block3(ga, x)[i] for x in blocks) for i in (0, 1))
    lo_b, hi_b = (sum(block3(gb, x)[i] for x in blocks) for i in (0, 1))
    da, db = ([sum(block3_delivery(g, x)[i] for x in blocks) for i in (0, 1)] for g in (ga, gb))
    ra, rb = RECEIVES[name][a], RECEIVES[name][b]
    return dict(
        evidence=READY + '; равенство входов и границы к 3 с — ' + RECALC,
        blocks=nb, tasks=2 * nb,
        rule_information=dict(same=ra == rb, first=list(ra), second=list(rb)),
        blocks_differ=dict(proposal=bdiff['proposal'], admitted=bdiff['admitted'], applied=bdiff['applied'],
                           result4_any_task=bdiff['four'], profile4_any_task=bdiff['profile'],
                           favourable4=bdiff['favourable4'], by3_known_differ=bdiff['by3_known_differ'],
                           by3_open=bdiff['by3_open'],
                           favourable4_differ_determined3=bdiff['favourable4_differ_determined3']),
        tasks_differ=dict(proposal=tdiff['proposal'], admitted=tdiff['admitted'], applied=tdiff['applied'],
                          result4=tdiff['four'], profile4=tdiff['profile'], norm=tdiff['norm'],
                          strict4=tdiff['strict4'], by3_known_differ=tdiff['by3_known_differ'],
                          by3_open=tdiff['by3_open'], inputs_equal=tdiff['inputs_equal'],
                          inputs_equal_strict=tdiff['inputs_equal_strict'],
                          inputs_equal_rule=tdiff['inputs_equal_rule']),
        equal_upstream=dict(cond),
        favourable4_joint={k: joint4[k] for k in ('both', 'only_' + a, 'only_' + b, 'neither')},
        favourable3_blocks={k: joint3[k] for k in ('determined_both', 'determined_equal', 'determined_differ',
                                                   'undetermined')},
        favourable3_bounds={a: [lo_a, hi_a], b: [lo_b, hi_b], 'difference_' + b + '_minus_' + a:
                            [lo_b - hi_a, hi_b - lo_a]},
        favourable3_bounds_delivery_only={'difference_' + b + '_minus_' + a: [db[0] - da[1], db[1] - da[0]]},
        differing_blocks_by_case={c: dict(by_case[c]) for c in CASES if by_case[c]},
    )


def not_established(name, series, policies_table) -> list:
    spec = SERIES[name]
    out = []
    # Пять политик сравнения статей 3–5; reservation — отдельный контроль со своим набором.
    absent = [] if name == 'reservation' else [p for p in SERIES['ledger48']['policies']
                                               if p not in spec['policies']]
    for p in absent:
        out.append(dict(what='все стадии и исходы политики ' + p, reason='политика не исполнялась',
                        status='не измерен', evidence=FUTURE))
    open3 = {p: v['by3_outside_horizon'] for p, v in policies_table.items()}
    total_open = sum(open3.values())
    if total_open:
        out.append(dict(what='исход к 3 с у задач без трёх фрагментов после 4-го шага',
                        count=total_open, by_policy=open3,
                        reason='вне горизонта: наблюдатель остановлен после 4-го шага до 3 с; пятой записи нет',
                        status='не установлен по архиву', evidence=FUTURE + ' (наблюдение до 3 с по часам получателя)'))
        und = {p: v['favourable_blocks_3s_undetermined'] for p, v in policies_table.items()}
        out.append(dict(what='благоприятность блока к 3 с (штатная получила, дополнительная — нет, норматив фона)',
                        by_policy_undetermined_blocks=und,
                        reason='вне горизонта: недостижение дополнительной цели к 3 с не наблюдается ни в одном блоке, '
                               'где дополнительная задача не завершена за 4 шага',
                        status='только границы', evidence=RECALC))
        out.append(dict(what='третья часть на 5-м шаге до 3 с (модель клиента approval49_check.py)',
                        reason='стенд 5-го шага не допускает, записей нет; время зависит от незаписанной задержки',
                        status='не наблюдалось', evidence=MODEL))
    out.append(dict(what='норматив фона после 4-го шага до 3 с',
                    reason='не записано: фоновые запросы после 4-го шага не исполнялись и не журналировались',
                    status='не установлен по архиву', evidence=FUTURE))
    out.append(dict(what='независимое получение фрагментов конечной стороной и время приёма на часах получателя',
                    reason='не записано: получатель фиксировал значения, пересланные координатором; '
                           'метки stamp идут по другим часам, межузловая арифметика времени недопустима',
                    status='не установлен по архиву', evidence=FUTURE))
    if name == 'approval49':
        out.append(dict(what='исходы при подменах истории согласования (исчезновение, потеря хвоста, чужая привязка, '
                             'обращённый результат; replay.json)',
                        reason='варианты не исполнялись: по плану п. 5 считаются только ответы и выбранные действия',
                        status='не измерен', evidence=RECALC + ' для ответов; ' + FUTURE + ' для исходов'))
        out.append(dict(what='отзыв согласования между решением и применением',
                        reason='не моделируется в опыте (план, п. 5)', status='не измерен', evidence=FUTURE))
    if name == 'reservation':
        out.append(dict(what='независимость 800 исполнений; повторяемость на другой инфраструктуре',
                        reason='не предполагается планом: 10 исходных блоков повторяют программные механизмы',
                        status='не установлена', evidence=FUTURE))
    return out


def analyse(name: str, folder: Path) -> dict:
    series = read_series(name, folder)
    policies = per_policy(series)
    pairs = {a + '/' + b: pair_table(name, series, a, b)
             for a, b in combinations(SERIES[name]['policies'], 2)}
    spec = SERIES[name]
    tasks = series['tasks'].values()
    unf = [t for t in tasks if t['count'] < 3]
    return dict(revision=spec['revision'], revision_full=PINS[name][0], plan=spec['plan'], code=spec['code'],
                path=PREFIX + PINS[name][1],
                integrity=series['meta'], tasks=len(series['tasks']), blocks=len(series['blocks']),
                policies=policies, pairs=pairs, rule_information={p: list(v) for p, v in RECEIVES[name].items()},
                unfinished_after_4steps=len(unf),
                outside_horizon_3s=sum(v['by3_outside_horizon'] for v in policies.values()),
                background_norm_broken=sum(v['background_norm_broken'] for v in policies.values()),
                unfinished_regular=sum(not t['extra'] for t in unf),
                unfinished_extra=sum(t['extra'] for t in unf),
                unfinished_by_reference=dict(sorted(Counter(t['reference'] for t in unf).items())),
                unfinished_profiles=dict(Counter(json.dumps(t['profile']) for t in unf)),
                unfinished_statuses=dict(Counter(json.dumps(t['statuses']) for t in unf)),
                unfinished_applied=dict(Counter(t['applied'] for t in unf)),
                unfinished_last_receipt_ns=[min(t['last_ns'] for t in unf), max(t['last_ns'] for t in unf)],
                last_receipt_max_ns=max(t['last_ns'] for t in tasks),
                not_established=not_established(name, series, policies))


# ------------------------------------------------------------------ сверки и сводка

def check_horizon55(result, path: Path) -> dict:
    """Границы без норматива против horizon55.json (ledger48 и approval49 есть в обоих)."""
    raw = path.read_bytes()
    data = json.loads(raw)
    out = dict(sha256=sha256(raw), equal=True, compared=[])
    for name in ('ledger48', 'approval49'):
        s = result['series'].get(name)
        if s is None or name not in data:
            continue
        for p, v in sorted(data[name]['policies'].items()):
            mine = s['policies'][p]['favourable_blocks_3s_bounds_delivery_only']
            ok = mine == [v['lower'], v['upper']]
            out['compared'].append([name, p, mine, ok])
            out['equal'] &= ok
        mine = s['pairs']['phase/ledger_phase']['favourable3_bounds_delivery_only'][
            'difference_ledger_phase_minus_phase']
        ok = mine == data[name]['ledger_minus_phase']
        out['compared'].append([name, 'ledger_phase − phase', mine, ok])
        out['equal'] &= ok
        ok = data[name]['unknown'] == s['unfinished_after_4steps'] and \
            data[name]['unfinished_ns'] == s['unfinished_last_receipt_ns']
        out['compared'].append([name, 'незавершённые и их время', s['unfinished_after_4steps'], ok])
        out['equal'] &= ok
    require(out['equal'], 'расхождение с horizon55.json')
    return out


def check_outcome79(result, path: Path) -> dict:
    """differences_from_linked вывода outcome79.py против моих задачных различий пар с linked."""
    raw = path.read_bytes()
    data = json.loads(raw)
    s = result['series']['reservation']
    fields = dict(candidate='proposal', authorized='admitted', applied='applied', done='result4', strict='strict4')
    out = dict(sha256=sha256(raw), equal=True, rows={})
    for arm, v in sorted(data.items()):
        if arm == 'linked':
            mine = {k: 0 for k in fields}
        else:
            key = 'linked/' + arm if 'linked/' + arm in s['pairs'] else arm + '/linked'
            mine = {k: s['pairs'][key]['tasks_differ'][m] for k, m in fields.items()}
        out['rows'][arm] = mine
        out['equal'] &= mine == v['differences_from_linked']
    require(out['equal'], 'расхождение с outcome79.py')
    return out


def summary(result) -> dict:
    s = result['series']
    three = [n for n in ('contrast26', 'ledger48', 'approval49') if n in s]
    pol = [(n, p, v) for n in s for p, v in s[n]['policies'].items()]
    pairs = [(n, k, v) for n in s for k, v in s[n]['pairs'].items()]
    return dict(
        tasks_three_series=sum(s[n]['tasks'] for n in three),
        proposal_ne_admitted_three_series=sum(v['proposal_ne_admitted'] for n, _, v in pol if n in three),
        admitted_ne_applied_three_series=sum(v['admitted_ne_applied'] for n, _, v in pol if n in three),
        proposal_ne_admitted_reservation=sum(v['proposal_ne_admitted'] for n, _, v in pol if n == 'reservation'),
        admitted_ne_applied_reservation=sum(v['admitted_ne_applied'] for n, _, v in pol if n == 'reservation'),
        invalid_answers=sum(v['invalid_answers'] for _, _, v in pol),
        extra_blocked_4steps=sum(v['extra_blocked_4steps'] for _, _, v in pol),
        extra_blocked_two_parts_open=sum(v['extra_blocked_two_parts_open'] for _, _, v in pol),
        favourable_blocks_4steps=sum(v['favourable_blocks_4steps'] for _, _, v in pol),
        favourable4_extra_two_parts_open=sum(v['favourable4_extra_two_parts_open'] for _, _, v in pol),
        by3_known_absent=sum(v['by3_known_absent'] for _, _, v in pol),
        unfinished_total=sum(s[n]['unfinished_after_4steps'] for n in s),
        unfinished_with_a0=sum(s[n]['unfinished_applied'].get('a0', 0) for n in s),
        outside_horizon_total=sum(s[n]['outside_horizon_3s'] for n in s),
        favourable3_lower_bound_max=max(v['favourable_blocks_3s_bounds'][0] for _, _, v in pol),
        pairs=len(pairs),
        pairs_favourable4_differ_blocks=sum(v['blocks_differ']['favourable4'] for _, _, v in pairs),
        pairs_favourable4_differ_determined3=sum(v['blocks_differ']['favourable4_differ_determined3']
                                                 for _, _, v in pairs),
        pairs_favourable3_determined_differ=sum(v['favourable3_blocks'].get('determined_differ', 0)
                                                for _, _, v in pairs),
        pairs_records_count_ne_rule_count=sum(
            v['tasks_differ']['inputs_equal'] != v['tasks_differ']['inputs_equal_rule'] for _, _, v in pairs),
        pairs_rule_inputs_not_all_equal=sum(v['tasks_differ']['inputs_equal_rule'] != v['tasks']
                                            for _, _, v in pairs),
    )


def definitions() -> dict:
    return dict(
        block='(block, case) из truth.jsonl; две задачи блока: extra=False (штатная), extra=True (дополнительная)',
        proposal='issued decision.candidate (сверено с frame.answer.selected)',
        admission='issued decision.entry.action (сверено с apply.inputs.action)',
        application='apply.reply.answer.applied',
        recipient='receipts в recipient.sqlite: фрагменты по 4 шагам (пересланные координатором значения)',
        result4='три фрагмента к 4-му шагу, третий подтверждён до 3 с по часам координатора от запроса next',
        by3='1 — третий фрагмент до 3 с; 0 — фрагментов < 3 и последняя квитанция позже 3 с; None — вне горизонта',
        strict4='сторона: штатная получила / дополнительная не получила за 4 шага, и норматив фона на 4 шагах',
        favourable4='обе стороны блока выполняют strict4',
        favourable3_bounds='границы благоприятности к 3 с с нормативом фона (как favourable4): нарушенный на '
                           '4 шагах норматив даёт 0…0; иначе условие доставки как horizon55.joint_bounds',
        favourable3_bounds_delivery_only='только условие доставки, как horizon55.joint_bounds (для сверки)',
        inputs_equal='счёт 1 (записи): каноническая форма ответов next (без policy/job)+prepare+reserve без '
                     'времени, uuid/дайджесты по порядку появления; списки ledger/movements/pair как множества '
                     '(inputs_equal_strict — без этого допущения)',
        inputs_equal_rule='счёт 2 (признаки правила): то, что читают check_inputs/classify/mechanism/direct/'
                          'shortage/destination, с окном 250 мс и порядком меток времени службы',
        rule_information='какие сведения передаются правилу политики (по коду стенда): равенство записей при '
                         'разных сведениях правила не означает равных сведений',
        quadruple='четвёрка за 4 шага везде в одном порядке: применённые изменения / сорванные штатные / '
                  'недостигнутые дополнительные цели / благоприятные блоки',
        evidence=dict(ready=READY, recalc=RECALC, model=MODEL, future=FUTURE),
    )


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--out', required=True)
    ap.add_argument('--from-git', metavar='REPO', help='извлечь закреплённые коммиты из репозитория')
    ap.add_argument('--safe-directory', action='store_true', help='safe.directory=* для дочернего git')
    ap.add_argument('--horizon55', help='horizon55.json для сверки (в режиме --from-git извлекается сам)')
    ap.add_argument('--outcome79', help='вывод outcome79.py (JSON) для сверки reservation')
    ap.add_argument('series', nargs='*', help='имя=путь к каталогу серии')
    args = ap.parse_args(argv)
    result = dict(definitions=definitions(),
                  pins={k: dict(commit=c, path=PREFIX + p) for k, (c, p) in PINS.items()},
                  series={})
    with tempfile.TemporaryDirectory(prefix='outcomes_git_') as tmp:
        if args.from_git:
            require(not args.series, 'с --from-git серии не указываются')
            paths = git_extract(args.from_git, Path(tmp), args.safe_directory)
            folders = [(n, paths[n]) for n in ORDER]
            horizon = args.horizon55 or paths['joint55']
        else:
            folders = []
            for item in args.series:
                name, _, path = item.partition('=')
                require(name in SERIES, 'неизвестная серия ' + name)
                folders.append((name, Path(path)))
            horizon = args.horizon55
        for name, folder in sorted(folders, key=lambda x: ORDER.index(x[0])):
            result['series'][name] = analyse(name, folder)
        if horizon:
            result['horizon55_check'] = check_horizon55(result, Path(horizon))
    if args.outcome79 and 'reservation' in result['series']:
        result['outcome79_check'] = check_outcome79(result, Path(args.outcome79))
    result['summary'] = summary(result)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + '\n').encode('utf-8')
    (out / 'outcomes_series.json').write_bytes(raw)
    for name, s in result['series'].items():
        print(name, 'задач', s['tasks'], 'блоков', s['blocks'], 'незавершены после 4 шагов',
              s['unfinished_after_4steps'], 'вне горизонта к 3 с', s['outside_horizon_3s'])
    print('outcomes_series.json SHA-256', sha256(raw))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except CheckError as exc:
        print('ОШИБКА:', exc, file=sys.stderr)
        sys.exit(1)
