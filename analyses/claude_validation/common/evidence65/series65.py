"""Five-item completeness check of saved policy-comparison series (message 65).

Recounts, from saved primary records only, for each series and policy:
  1. outcome observed up to one common deadline (versus a step limit);
  2. recipient-side outcome linked by operation key and independent of the
     coordinator copy;
  3. routine task outcome in the same block;
  4. estimate recorded before the decision, with its time;
  5. measured service constraints (errors, latency, CPU, readiness).

Standard library only, deterministic. No network, no stand access.

    python -I -B -X utf8 series65.py --root <repository root> [--out series65.json]
    python -I -B -X utf8 series65.py --root <repository root> --check series65.json

All data paths are repository-relative inside --root.
"""
import argparse
import csv
import json
import re
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

MAIN = '727989b7'
BRANCH = '9639bfb'
DEADLINE_NS = 3_000_000_000
PHASES = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')
CL = 'analyses/article_chain_20261221/closed_loop'

# (series name, archive dir, estimate file, decision file or None)
CLOSED_LOOP = (
    ('pilot1', CL + '/measured', 'forecasts.jsonl', 'decisions.jsonl'),
    ('pilot2', CL + '/contrast/observed', 'forecasts.jsonl', 'decisions.jsonl'),
    ('ledger48', CL + '/ledger48/observed', 'issued.jsonl', None),
    ('disagreement48', CL + '/disagreement48/observed', 'issued.jsonl', None),
    ('approval49', CL + '/approval49/observed', 'issued.jsonl', None),
    ('contrast26', CL + '/contrast26/observed', 'issued.jsonl', None),
    ('reservation', CL + '/reservation/observed', 'issued.jsonl', None),
)

LAB = 'experiments/article4-service-constraints-lab-v04'
LAB_CSV = (
    ('r01', LAB + '/analysis/evaluation/episodes.csv'),
    ('r02', LAB + '/r02/analysis/evaluation/episodes.csv'),
    ('r03', LAB + '/r03/analysis/evaluation/episodes.csv'),
)
MEASURES = ('new_errors', 'latency_p95_ms', 'sampled_cpu_pct', 'readiness_s')


def jsonl(path):
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                yield json.loads(line)


def keys_with(obj, words, found):
    """Collect dictionary keys that contain any of the given words (lower case)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            lk = str(k).lower()
            for w in words:
                if w in lk:
                    found[w] += 1
            keys_with(v, words, found)
    elif isinstance(obj, list):
        for v in obj:
            keys_with(v, words, found)


def op(identity):
    return identity['operation']


def estimate_computed(est):
    """An estimate frame counts as computed only if it names a mechanism.

    Frames with reason static, observable or disagreement carry mechanism,
    facts and dependency null and all six phases q0-q5: no estimate was made.
    """
    return est is not None and est['answer'].get('mechanism') is not None


def recipient_db(path):
    """Schema check and slot range of a recipient database, opened read-only."""
    if not path.exists():
        return None
    con = sqlite3.connect('file:' + path.resolve().as_posix() + '?mode=ro&immutable=1', uri=True)
    try:
        sql = [r[0] for r in con.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL")]
        check = sum(1 for x in sql if re.search(r'CHECK\s*\(\s*slot\s+BETWEEN\s+1\s+AND\s+4\s*\)',
                                                x, re.I))
        lo, hi, n = con.execute('SELECT min(slot), max(slot), count(*) FROM receipts').fetchone()
    finally:
        con.close()
    return dict(check_slot_between_1_and_4=check, receipts=n, min_slot=lo, max_slot=hi)


GOALS = ('delivered', 'open')

# Fields kept empty (None) in every series of this recount. They need, for the same key, the recipient's own
# deadline record and the coordinator's confirmation on a valid recipient clock (Codex message 66, rule 1);
# coordinator receipts alone never give them.
RULE1_PLACEHOLDERS = ('confirmed', 'excluded_routine_not_delivered', 'additional_not_delivered',
                      'routine_not_delivered')
RULE1_NOTE = ('пустые поля: для них нужны запись получателя о наблюдении до срока и подтверждение координатора '
              'по тому же ключу на действующих часах (правило 1 сообщения 66); по квитанциям координатора они '
              'не определяются')


def goal_status(e, deadline_ns=DEADLINE_NS):
    """Status of one task at the common deadline from the coordinator's receipts (one clock: the coordinator process).

    delivered: a receipt with complete=true arrived before the deadline on the coordinator clock (counted from the
    episode's 'next' call); delivery cannot be undone, so the goal is settled. open: everything else, including a
    receipt that arrived at or after the deadline: the arrival of the coordinator's copy is not the time of delivery
    at the recipient, and the series have no recipient deadline record. Non-delivery is never derived here (rule 1
    of message 66).
    """
    if e['start'] is None:
        return 'open'
    rs = list(e['receipts'].values())
    if any(r['complete'] and r['arrived'] - e['start'] < deadline_ns for r in rs):
        return 'delivered'
    return 'open'


def joint_at_deadline(blocks):
    """Each goal and the joint defence outcome at the common deadline, per block.

    Joint success: the additional task NOT delivered by the deadline AND the routine task delivered by it. With
    coordinator receipts only, success is never confirmed: excluded when the additional task is delivered; open
    otherwise. The fields of RULE1_PLACEHOLDERS stay None until a series carries the recipient's deadline record
    plus the coordinator confirmation. The receipts repeat the coordinator's copy of the service reply (item 2).
    """
    m = {'{}/{}'.format(a, r): 0 for a in GOALS for r in GOALS}
    for b in blocks:
        m['{}/{}'.format(b[True]['goal'], b[False]['goal'])] += 1
    g = lambda a, r: m['{}/{}'.format(a, r)]
    out = dict(
        units=len(blocks), matrix_additional_routine=m,
        additional=dict((x, sum(g(x, r) for r in GOALS)) for x in GOALS),
        routine=dict((x, sum(g(a, x) for a in GOALS)) for x in GOALS),
        excluded_both_delivered=g('delivered', 'delivered'),
        excluded_routine_open=g('delivered', 'open'),
        open_routine_delivered=g('open', 'delivered'),
        open_routine_open=g('open', 'open'),
        rule1_placeholders=dict({k: None for k in RULE1_PLACEHOLDERS}, note=RULE1_NOTE))
    out['excluded'] = out['excluded_both_delivered'] + out['excluded_routine_open']
    out['open'] = out['open_routine_delivered'] + out['open_routine_open']
    assert out['excluded'] + out['open'] == len(blocks)
    return out


def closed_loop(root, name, rel, est_name, dec_name):
    base = root / rel
    truth = {}
    for o in jsonl(base / 'truth.jsonl'):
        if 'identity' in o:
            truth[op(o['identity'])] = o
    ep = {k: dict(steps={}, receipts={}, start=None, apply_sent=None,
                  estimate=None, decision_at=None, cpu=False, ready=False) for k in truth}
    words = defaultdict(int)
    for c in jsonl(base / 'calls.jsonl'):
        r = c['reply']
        e = ep[op(r['identity'])]
        kind = r['kind']
        local = defaultdict(int)
        keys_with(r.get('answer'), ('cpu', 'ready'), local)
        for w, v in local.items():
            words[w] += v
        e['cpu'] = e['cpu'] or local['cpu'] > 0
        e['ready'] = e['ready'] or local['ready'] > 0
        if kind == 'next':
            e['start'] = c['sent']
        elif kind == 'apply':
            e['apply_sent'] = c['sent']
        elif kind == 'step':
            a = r['answer']
            row = a['row'] if 'row' in a else a
            e['steps'][row['slot']] = row
        elif kind == 'receipt':
            a = r['answer']
            e['receipts'][a['slot']] = dict(arrived=c['arrived'], count=a['count'],
                                            complete=a['complete'],
                                            observed=c['inputs']['observed'])
    for o in jsonl(base / est_name):
        if 'answer' in o and 'tick' in o:
            ep[op(o['identity'])]['estimate'] = o
        elif 'at' in o:
            ep[op(o['identity'])]['decision_at'] = o['at']
    if dec_name:
        for o in jsonl(base / dec_name):
            ep[op(o['identity'])]['decision_at'] = o['at']

    pol = defaultdict(lambda: defaultdict(int))
    reasons = defaultdict(lambda: defaultdict(int))
    roles = defaultdict(lambda: defaultdict(list))
    full = defaultdict(lambda: defaultdict(dict))
    max_slot = 0
    max_elapsed = 0
    for k, t in sorted(truth.items()):
        e = ep[k]
        p = pol[t['policy']]
        p['episodes'] += 1
        unit = (t['block'], t['case']) if 'case' in t else (t['block'], None)
        roles[t['policy']][unit].append(bool(t['extra']))
        slots = sorted(e['receipts'])
        max_slot = max([max_slot] + slots)
        last = e['receipts'][slots[-1]] if slots else None
        linked4 = slots == [1, 2, 3, 4]
        # receipts linked by operation key on consecutive steps 1..k, k >= 4
        linked = len(slots) >= 4 and slots == list(range(1, len(slots) + 1))
        relayed = linked and all(e['receipts'][s]['observed'] == e['steps'].get(s)
                                 for s in slots)
        p['receipts_4_linked'] += linked4
        p['receipts_equal_coordinator_copy'] += relayed
        complete = bool(last and last['complete'])
        elapsed = last['arrived'] - e['start'] if last and e['start'] is not None else None
        before3 = elapsed is not None and elapsed < DEADLINE_NS
        if elapsed is not None:
            max_elapsed = max(max_elapsed, elapsed)
            p['last_receipt_before_3s'] += before3
        # observation at or after the deadline: a step after the fourth or a
        # receipt that arrived at or after 3 s from the start of the episode
        reached = bool(slots) and (slots[-1] > 4 or not before3)
        p['observed_at_or_after_deadline'] += reached
        if t['extra']:
            p['extra_tasks'] += 1
            if linked4 and not complete:
                p['extra_not_complete_by_step4'] += 1
                p['extra_not_complete_by_step4_two_of_three'] += last['count'] == 2
        else:
            p['routine_tasks'] += 1
            p['routine_complete_by_step4'] += linked4 and complete
        est = e['estimate']
        computed = estimate_computed(est)
        timed = bool(est is not None and e['apply_sent'] is not None
                     and est.get('issued') is not None
                     and est['tick'] <= est['issued'] < e['apply_sent'])
        if est is not None:
            p['estimate_record'] += 1
            p['estimate_timed_before_apply'] += timed
            p['estimate_reason_static'] += est['answer'].get('reason') == 'static'
            p['estimate_computed_timed_before_apply'] += computed and timed
            if not computed:
                p['estimate_not_computed'] += 1
                p['estimate_not_computed_all_six_phases'] += (
                    tuple(est['answer'].get('phases') or ()) == PHASES)
                reasons[t['policy']][str(est['answer'].get('reason'))] += 1
        steps_ok = sorted(e['steps']) == [1, 2, 3, 4] and all(
            isinstance(e['steps'][s].get('work'), dict)
            and 'status' in e['steps'][s]['work'] and 'elapsed' in e['steps'][s]['work']
            for s in e['steps'])
        steps_all = bool(slots) and sorted(e['steps']) == slots and all(
            isinstance(e['steps'][s].get('work'), dict)
            and 'status' in e['steps'][s]['work'] and 'elapsed' in e['steps'][s]['work']
            for s in e['steps'])
        p['background_status_and_latency_4_steps'] += steps_ok
        p['cpu_and_ready_keys'] += e['cpu'] and e['ready']
        goal = goal_status(e)
        role = 'extra' if t['extra'] else 'routine'
        # consistency: 'delivered' equals completion by step 4 before 3 s in the saved series
        p['{}_delivered_by_step4_before_3s'.format(role)] += bool(linked4 and complete and before3)
        p['{}_goal_delivered'.format(role)] += goal == 'delivered'
        full[t['policy']][unit][bool(t['extra'])] = dict(
            goal=goal,
            linked4=linked4, independent=linked and not relayed,
            estimate=computed and timed, measured=steps_ok,
            deadline=reached, measured_all_four=steps_all and e['cpu'] and e['ready'],
            delivered_before_3s=complete and before3,
            complete_by_step4=linked4 and complete)
    out = {}
    for name_p in sorted(pol):
        p = dict(pol[name_p])
        blocks = roles[name_p]
        b_all = [b for b in full[name_p].values() if set(b) == {True, False}]
        p['units'] = len(blocks)
        p['units_with_one_routine_and_one_extra'] = sum(
            1 for v in blocks.values() if sorted(v) == [False, True])
        # All five: both tasks observed at or after the common deadline, an
        # independent recipient record, both roles in the block, a computed estimate
        # timed before apply, errors, latency, CPU and readiness keys.
        p['units_all_five'] = sum(
            1 for b in b_all if all(
                x['deadline'] and x['independent'] and x['estimate'] and x['measured_all_four']
                for x in b.values()))
        p['units_with_items_3_4_and_errors_latency'] = sum(
            1 for b in b_all if all(
                x['linked4'] and x['estimate'] and x['measured'] for x in b.values()))
        p['units_with_independent_recipient'] = sum(
            1 for b in b_all if all(x['independent'] for x in b.values()))
        # Outcome of both tasks at 3 s. Delivery cannot be undone: if both tasks were
        # complete by step 4 and before 3 s, both are delivered at 3 s (settled).
        # Every other block is open: no record after step 4.
        p['units_settled_at_3s_both_delivered'] = sum(
            1 for b in b_all if all(x['delivered_before_3s'] for x in b.values()))
        p['units_open_at_3s'] = len(b_all) - p['units_settled_at_3s_both_delivered']
        fav = [b for b in b_all if b[False]['complete_by_step4']
               and not b[True]['complete_by_step4']]
        p['units_favourable_by_step4'] = len(fav)
        p['units_favourable_by_step4_open_at_3s'] = sum(
            1 for b in fav if not all(x['delivered_before_3s'] for x in b.values()))
        p['joint_at_3s'] = joint_at_deadline(b_all)
        if reasons[name_p]:
            p['estimate_not_computed_by_reason'] = dict(sorted(reasons[name_p].items()))
        out[name_p] = dict(sorted(p.items()))
    return dict(path=rel, revision=MAIN, evidence='пересчёт сохранённых записей',
                max_receipt_slot=max_slot, max_last_receipt_ns=max_elapsed,
                deadline_ns=DEADLINE_NS, answer_keys_cpu=words['cpu'],
                recipient_db=recipient_db(base / 'recipient.sqlite'),
                answer_keys_ready=words['ready'], policies=out)


def lab(root, name, rel):
    pol = defaultdict(lambda: defaultdict(int))
    with open(root / rel, encoding='utf-8', newline='') as f:
        for row in csv.DictReader(f):
            p = pol[row['policy']]
            p['windows'] += 1
            x_all = all(row.get('X_' + m, '') != '' for m in MEASURES)
            u_all = all(row.get('U_' + m, '') != '' for m in MEASURES)
            p['measured_all_four_X'] += x_all
            p['forecast_all_four_U'] += u_all
            deadline = any('deadline' in c for c in row)
            recipient = any('recipient' in c for c in row)
            extra = any('extra' in c for c in row)
            routine = any('routine' in c for c in row)
            p['has_recipient_or_extra_task_column'] += recipient or extra
            p['has_deadline_column'] += deadline
            # one-off check of the old information right after the action
            probe = 'old_success' in row and 'new_success' in row
            p['has_old_new_probe_columns'] += probe
            if probe:
                invalid = row.get('expected_old_information_invalid') == 'True'
                p['old_information_expected_invalid'] += invalid
                p['old_information_expected_invalid_and_old_failed'] += (
                    invalid and row['old_success'] == 'False')
                p['new_information_succeeded'] += row['new_success'] == 'True'
            # all five from the columns of the window: an extra-task outcome to a
            # deadline, a recipient record, a routine task, U and X for all four
            p['units_all_five'] += deadline and recipient and extra and routine and x_all and u_all
            p['units_items_3_4_errors_latency'] += routine and u_all and x_all
    return dict(path=rel, revision=MAIN, evidence='пересчёт сохранённых записей',
                policies={k: dict(sorted(v.items())) for k, v in sorted(pol.items())})


YES, NO, NA = 'есть', 'нет', 'не применимо'
RC, RD, RK = 'пересчёт сохранённых записей', 'чтение документа', 'чтение кода'


def item(status, n=None, N=None, field='', note='', evidence=RC):
    return dict(status=status, n=n, N=N, field=field, note=note, evidence=evidence)


def closed_loop_rows(name, s):
    rows = []
    for pol, q in s['policies'].items():
        E, U = q['episodes'], q['units']
        extra_nc = q.get('extra_not_complete_by_step4', 0)
        two = q.get('extra_not_complete_by_step4_two_of_three', 0)
        nc = q.get('estimate_not_computed', 0)
        done = q['estimate_computed_timed_before_apply']
        if nc == 0:
            forecast = item(YES, done, E, 'issued.jsonl или forecasts.jsonl: answer.mechanism, '
                            'tick, issued < apply.sent',
                            'оценка фазы до применения с отметкой времени; прогноз обслуживания '
                            'отдельным полем не записан')
        elif done == 0:
            forecast = item(NO, 0, E, 'issued.jsonl: answer.mechanism = null, phases q0–q5',
                            'оценка не вычислялась: записано только выбранное действие с отметкой '
                            'времени; reason {}; фазы q0–q5 в {}/{}'.format(
                                ', '.join('{} {}'.format(r, v) for r, v in
                                          q['estimate_not_computed_by_reason'].items()),
                                q.get('estimate_not_computed_all_six_phases', 0), E))
        else:
            forecast = item('частично', done, E, 'issued.jsonl: answer.mechanism',
                            'оценка вычислена в {}/{}; не вычислялась в {}/{}'.format(
                                done, E, nc, E))
        rows.append(dict(
            series=name, policy=pol, source=s['path'], revision=s['revision'],
            unit='блок плана (штатная и дополнительная задача)', N=U, episodes=E,
            horizon='предел шагов: 4 шага, затем записей нет',
            outcome_at_3s=dict(
                settled_both_delivered=q['units_settled_at_3s_both_delivered'],
                open=q['units_open_at_3s'], N=U,
                favourable_by_step4=q['units_favourable_by_step4'],
                favourable_by_step4_open=q['units_favourable_by_step4_open_at_3s'],
                note='исход обеих задач определён, если обе задачи завершены к четвёртому шагу до 3 с: '
                     'доставка необратима, обе доставлены, предотвращения нет; в остальных блоках '
                     'исход хотя бы одной задачи открыт; совместный исход см. joint_at_3s'),
            joint_at_3s=dict(
                q['joint_at_3s'],
                note='каждая цель отдельно и совместный исход к 3 с по квитанциям, повторяющим копию '
                     'координатора; статус задачи: доставлена (полная квитанция раньше 3 с по часам '
                     'координатора) или открыта; успех защиты: дополнительная задача не доставлена к '
                     'сроку и штатная доставлена к нему; исключён, если дополнительная доставлена; '
                     'открыт в остальных блоках; подтверждённого успеха и недоставки по таким '
                     'квитанциям нет (поля rule1_placeholders пусты)'),
            items=dict(
                deadline=item(NO, q['observed_at_or_after_deadline'], E,
                              'calls.jsonl: receipt slot 1..4',
                              'наблюдений после четвёртого шага или после 3 с {}/{}; наибольший номер '
                              'шага {}; последняя квитанция до 3 с в {}/{} эпизодах; '
                              'дополнительная задача не завершена к четвёртому шагу в {}/{} '
                              '(из них 2 части из 3: {}); итог открытых блоков до общего срока '
                              'не наблюдался'.format(
                                  q['observed_at_or_after_deadline'], E,
                                  s['max_receipt_slot'], q['last_receipt_before_3s'], E,
                                  extra_nc, q['extra_tasks'], two)),
                recipient=item(NO, q['receipts_equal_coordinator_copy'], E,
                               'calls.jsonl: recorder receipt inputs.observed',
                               'квитанции получателя по ключу операции есть в {}/{} эпизодах; '
                               'содержимое совпадает с копией координатора в {}/{}; '
                               'блоков с независимой записью {}/{}'.format(
                                   q['receipts_4_linked'], E, q['receipts_equal_coordinator_copy'], E,
                                   q['units_with_independent_recipient'], U)),
                routine=item(YES, q['units_with_one_routine_and_one_extra'], U,
                             'truth.jsonl: extra=false; recorder receipt complete',
                             'штатная задача завершена к четвёртому шагу в {}/{}; итог ограничен '
                             'четырьмя шагами'.format(q['routine_complete_by_step4'], q['routine_tasks'])),
                forecast=forecast,
                constraints=item(NO, q['background_status_and_latency_4_steps'], E,
                                 'calls.jsonl: step row work.status, work.elapsed',
                                 'ошибки и задержка фона на 4 шагах есть в {}/{}; ключей cpu {} и ready {} '
                                 'в ответах архива; эпизодов с обоими ключами {}/{}; ЦП и готовность '
                                 'не измерялись'.format(
                                     q['background_status_and_latency_4_steps'], E,
                                     s['answer_keys_cpu'], s['answer_keys_ready'],
                                     q['cpu_and_ready_keys'], E)),
            ),
            estimate_not_computed=nc,
            units_all_five=q['units_all_five'],
            units_items_3_4_errors_latency=q['units_with_items_3_4_and_errors_latency'],
            evidence=RC))
    return rows


def lab_rows(name, s):
    rows = []
    for pol, q in s['policies'].items():
        W = q['windows']
        probe = q['has_old_new_probe_columns']
        if probe:
            probe_note = ('однократная проверка прежних сведений сразу после действия '
                          '(old_success, new_success) в {}/{} окнах; ожидаемо недействительные '
                          'прежние сведения не сработали в {}/{}; новые сработали в {}/{}; это не '
                          'наблюдение до общего срока и не запись получателя').format(
                              probe, W, q['old_information_expected_invalid_and_old_failed'],
                              q['old_information_expected_invalid'],
                              q['new_information_succeeded'], W)
        else:
            probe_note = 'столбцов old_success и new_success нет'
        rows.append(dict(
            series='article4-' + name, policy=pol, source=s['path'], revision=s['revision'],
            unit='проверочное окно', N=W, episodes=W,
            horizon='общее окно из 200 назначенных запросов фона; исхода дополнительной задачи нет',
            old_information_probe=dict(
                windows=probe, expected_invalid=q.get('old_information_expected_invalid', 0),
                expected_invalid_old_failed=q.get(
                    'old_information_expected_invalid_and_old_failed', 0),
                new_succeeded=q.get('new_information_succeeded', 0), N=W),
            items=dict(
                deadline=item(NO, q['has_deadline_column'], W, 'episodes.csv',
                              'исхода дополнительной задачи к сроку в записи нет; ' + probe_note),
                recipient=item(NO, q['has_recipient_or_extra_task_column'], W, 'episodes.csv',
                               'столбцов получателя или дополнительной задачи нет'),
                routine=item(NO, 0, W, 'episodes.csv',
                             '200 назначенных запросов считаются фоном; штатной задачи со своим '
                             'сроком нет'),
                forecast=item(YES, q['forecast_all_four_U'], W, 'episodes.csv: U_*',
                              'таблица прогноза заморожена до проверочных окон'),
                constraints=item(YES, q['measured_all_four_X'], W, 'episodes.csv: X_*',
                                 'ошибки, p95 задержки, ЦП, готовность'),
            ),
            units_all_five=q['units_all_five'],
            units_items_3_4_errors_latency=q['units_items_3_4_errors_latency'], evidence=RC))
    return rows


def doc_all_five(items):
    """Blocks with all five in a row taken from a document.

    0 when any item is not present; None when every item is present, because the
    block-level conjunction then needs a recount of the records.
    """
    return 0 if any(v['status'] != YES for v in items.values()) else None


def doc_row(**kw):
    kw['units_all_five'] = doc_all_five(kw['items'])
    kw.setdefault('units_items_3_4_errors_latency', 0)
    return kw


def doc_rows():
    """Rows taken from documents (not recounted here)."""
    P = 'analyses/article_chain_20261221/'
    B = 'analyses/claude_validation/'
    rows = []
    for info, pols in (('поручение и остатки с проверкой противоречия', 960),
                       ('с учётом истории согласования', 960)):
        rows.append(doc_row(
            series='joint55', policy='static, phase, observable, ledger_phase, ledger_direct: ' + info,
            source=P + 'joint55/README.md', revision=MAIN, unit='точка плана (предложение)',
            N=pols, episodes=None, horizon='исполнения нет',
            items=dict(deadline=item(NA, note='расчёт до исполнения', evidence=RD),
                       recipient=item(NA, note='исходов нет', evidence=RD),
                       routine=item(NA, note='исходов нет', evidence=RD),
                       forecast=item(NO, note='повторный расчёт предложений без отметок времени',
                                     evidence=RD),
                       constraints=item(NA, note='измерений нет', evidence=RD)),
            evidence=RD))
    for pol in ('keep', 'readmit', 'no_readmit'):
        rows.append(doc_row(
            series='article4-r08', policy=pol, source=P + 'policy_sla_check/README.md; audit.py',
            revision=MAIN, unit='оценочное окно', N=48, episodes=48,
            horizon='общее окно 200 назначенных запросов; исхода дополнительной задачи нет',
            items=dict(deadline=item(NO, note='исхода дополнительной задачи нет', evidence=RD),
                       recipient=item(NO, note='получателя нет', evidence=RD),
                       routine=item(NO, note='200 запросов считаются фоном', evidence=RD),
                       forecast=item(YES, None, 48, 'четыре компонента прогноза',
                                     'превышений прогноза за два цикла по всем политикам 4/144',
                                     RD),
                       constraints=item(YES, None, 48, 'ошибки, p95, пик ЦП, готовность',
                                        'нарушений эксплуатационного предела 0/144', RD)),
            evidence=RD))
    rows.append(doc_row(
        series='article4-r04', policy='все', source='experiments/article4-service-constraints-lab-v04/README.md',
        revision=MAIN, unit='проверочное окно', N=0, episodes=0,
        horizon='проверочные окна не запускались',
        items={k: item(NA, note='144 проверочных окна не запускались', evidence=RD)
               for k in ('deadline', 'recipient', 'routine', 'forecast', 'constraints')},
        evidence=RD))
    rows.append(doc_row(
        series='stand57', policy='политик нет', source=P + 'stand57/README.md', revision=MAIN,
        unit='контрольный блок', N=7, episodes=None,
        horizon='окно 3500 мс; основных блоков 0',
        items=dict(deadline=item('частично', 4, 7, 'окно 3500 мс',
                                 'исход дополнительной задачи известен в 4/7 (C1 доставлена; C3, C4, '
                                 'C5 не доставлена) по README stand57 (оцениватель версии 2); по '
                                 'правилу 1 сообщения 66 не подтверждено: записи deadline_covered и '
                                 'подтверждения координатора в формате v2 нет; неизвестен в 3/7: в C2 '
                                 'и C7 наблюдение прервано (перезапуск, смена экземпляра получателя), в '
                                 'C6 у третьей части содержимое соседней задачи', RD),
                   recipient=item(YES, None, 7, 'отдельный узел-получатель',
                                  'запись на узле получателя; сообщения шли по туннелям через '
                                  'координатор', RD),
                   routine=item(YES, 7, 7, '', 'штатная задача доставлена во всех семи', RD),
                   forecast=item(NO, note='решения политики нет', evidence=RD),
                   constraints=item(NO, note='норматив плановых запросов; ЦП и готовность не '
                                    'указаны', evidence=RD)),
        evidence=RD))
    rows.append(doc_row(
        series='stand-3.4', policy='сравнение политик',
        source=B + 'common/stand/controls_run_v34', revision=BRANCH,
        unit='блок серии сравнения политик', N=0, episodes=0,
        horizon='серии сравнения политик нет',
        items={k: item(NA, note='блоков с полем политики 0; поле policy не найдено', evidence=RC)
               for k in ('deadline', 'recipient', 'routine', 'forecast', 'constraints')},
        evidence=RC))
    S34 = 'перепись BLOCKS65.md, blocks65.json'
    rows.append(doc_row(
        series='stand-3.4', policy='политик нет: контрольные блоки C1–C7, K1–K4',
        source=B + 'common/stand/controls_run_v34/controls-3500; .../interrupt-3500', revision=BRANCH,
        unit='локальный контрольный блок (петлевой интерфейс, не опыт)', N=11, episodes=None,
        horizon='окно 3500 мс, срок 3000 мс; один компьютер, 127.0.0.1',
        items=dict(
            deadline=item('частично', 9, 11, 'deadline_covered дополнительной задачи',
                          'на уровне получателя запись о наблюдении до срока 9/11 (нет в C2, C7: '
                          'получатель перезапущен, координатор записал coverage_unconfirmed); '
                          'подтверждённый полный блок (та же запись и coverage_confirmed координатора '
                          'по тем же пяти ключам на действующих часах получателя) 8/11; K4 — неполная '
                          'сверка (журнал координатора оборван); наличие двух записей не устанавливает '
                          'исход задачи; ' + S34, RC),
            recipient=item('частично', 9, 11, 'отдельный журнал получателя',
                           'показания получателя по дополнительной задаче (три части или запись о '
                           'наблюдении до срока) в 9/11; содержимое частей здесь не проверялось; '
                           + S34, RC),
            routine=item(YES, 11, 11, 'declare.side = regular',
                         'три части штатной задачи у получателя в 11/11; содержимое частей здесь не '
                         'проверялось; ' + S34, RC),
            forecast=item(NO, 0, 11, 'поля прогноза в формате нет',
                          'прогноза и решения политики нет: 0/11; ' + S34, RC),
            constraints=item(NO, 11, 11, 'request.status, request.latency_ns',
                             'ошибки и задержка обращений к тестовой службе 11/11; ЦП 0/11; '
                             'готовность 0/11; ' + S34, RC)),
        evidence=RC))
    rows.append(doc_row(
        series='comparability55', policy='static, phase, observable, ledger_phase, ledger_direct, periodic',
        source=B + 'article3/comparability55/COMPARABILITY55.md', revision=BRANCH,
        unit='предложение', N=960, episodes=None, horizon='исполнения нет',
        items={k: item(NA, note='расчёт по старым записям до исполнения; исход не измерен',
                       evidence=RD)
               for k in ('deadline', 'recipient', 'routine', 'forecast', 'constraints')},
        evidence=RD))
    rows.append(doc_row(
        series='article4-coverage', policy='все серии r01–r08',
        source=B + 'article4/README.md; article4/coverage_spec/COVERAGE_SPEC4.md', revision=BRANCH,
        unit='окно', N=1532, episodes=1532,
        horizon='окно фона; исхода дополнительной задачи нет',
        items=dict(deadline=item(NO, note='исхода атаки в журналах статьи 4 нет', evidence=RD),
                   recipient=item(NO, note='получателя нет', evidence=RD),
                   routine=item(NO, note='штатной задачи со своим сроком нет', evidence=RD),
                   forecast=item('частично', 990, 1532, 'U',
                                 'прогноз записан в 990/1532 окнах; в r04 прогноза нет; все четыре '
                                 'показателя в границах 937/990', RD),
                   constraints=item(YES, None, None, 'X1–X4', '', RD)),
        evidence=RD))
    for variant in ('основной', 'контрольный'):
        rows.append(doc_row(
            series='article5-series1', policy=variant, source=B + 'article5/README.md',
            revision=BRANCH, unit='эпизод', N=72, episodes=72,
            horizon='один процесс; конечного исхода нет',
            items=dict(deadline=item(NO, note='конечный исход неизвестен 144/144', evidence=RD),
                       recipient=item(NO, note='ключа получателя нет в 0/144 файлах эпизодов',
                                      evidence=RD),
                       routine=item(YES, 1428, 1440, 'штатные запросы',
                                    'есть только в сумме по запросам: 1428/1440 на вариант '
                                    '(12 — назначенный сбой); по эпизодам не пересчитано', RD),
                       forecast=item(NO, None, 72, 'prepared.selector_result',
                                     'прогноз выбранного действия в описании эпизода есть; '
                                     'отметка времени прогноза в отчёте не указана', RD),
                       constraints=item(NO, note='ошибки и срок штатных запросов; ЦП и готовность '
                                        'в отчёте не указаны', evidence=RD)),
            evidence=RD))
    return rows

NOT_EXAMINED = [
    'experiments/article4-service-constraints-lab-v04/r05',
    'experiments/article4-service-constraints-lab-v04 r06–r08 (архив 4a16641; r08 только через policy_sla_check)',
    'остальные каталоги closed_loop: authority29, binding37, control34, delivery30, demand41, '
    'fieldtrace32, influence31, intake33, obligation36, receiver28, request40, revision32, command',
    'серии *89–*99 в analyses/article_chain_20261221 (burst, clean, delay, jitter, joint, loss)',
]


def build(root):
    root = Path(root)
    cl = {n: closed_loop(root, n, rel, e, d) for n, rel, e, d in CLOSED_LOOP}
    lb = {n: lab(root, n, rel) for n, rel in LAB_CSV}
    rows = []
    for n in sorted(cl):
        rows += closed_loop_rows(n, cl[n])
    for n in sorted(lb):
        rows += lab_rows(n, lb[n])
    rows += doc_rows()
    joint_keys = ('units', 'excluded', 'excluded_both_delivered', 'excluded_routine_open',
                  'open', 'open_routine_delivered', 'open_routine_open')
    joint = {}
    for n in sorted(cl):
        pols = cl[n]['policies'].values()
        j = {k: sum(q['joint_at_3s'][k] for q in pols) for k in joint_keys}
        j['additional'] = {x: sum(q['joint_at_3s']['additional'][x] for q in pols) for x in GOALS}
        j['routine'] = {x: sum(q['joint_at_3s']['routine'][x] for q in pols) for x in GOALS}
        j['extra_not_complete_by_step4'] = sum(q.get('extra_not_complete_by_step4', 0) for q in pols)
        j['rule1_placeholders'] = dict({k: None for k in RULE1_PLACEHOLDERS}, note=RULE1_NOTE)
        joint[n] = j
    five = [n for n in sorted(cl) if not n.startswith('pilot')]
    pilots = [n for n in sorted(cl) if n.startswith('pilot')]
    tot = lambda names, k: sum(joint[n][k] for n in names)
    check66 = dict(
        five_series=five, pilots=pilots,
        excluded_routine_open_five_series=tot(five, 'excluded_routine_open'),
        excluded_routine_open_pilots={n: joint[n]['excluded_routine_open'] for n in pilots},
        extra_not_complete_by_step4_five_series=tot(five, 'extra_not_complete_by_step4'),
        extra_not_complete_by_step4_pilots={n: joint[n]['extra_not_complete_by_step4'] for n in pilots},
        extra_not_complete_by_step4_all=tot(five + pilots, 'extra_not_complete_by_step4'),
        # no confirmed joint success and no non-delivery with coordinator receipts only (rule 1 of message 66)
        confirmed_all=None,
        # episodes with a receipt at or after 3 s or a step after the fourth: 0 means the change of rule
        # (late receipt: open, no longer 'not delivered') moves no number of the saved series
        episodes_observed_at_or_after_deadline_all=sum(
            q['observed_at_or_after_deadline'] for n in cl for q in cl[n]['policies'].values()),
        # 'delivered' at 3 s equals completion by step 4 before 3 s, and 'open' additional tasks equal the
        # additional tasks not complete by step 4, in every closed_loop row
        rows_goal_status_equals_step4_counts=sum(
            1 for n in cl for q in cl[n]['policies'].values()
            if q['extra_goal_delivered'] == q['extra_delivered_by_step4_before_3s']
            and q['routine_goal_delivered'] == q['routine_delivered_by_step4_before_3s']
            and q['joint_at_3s']['additional']['open'] == q.get('extra_not_complete_by_step4', 0)),
        rows_closed_loop=sum(len(cl[n]['policies']) for n in cl))
    return dict(
        schema='series65-v3.1',
        joint_at_3s_by_series=joint,
        message66_check=check66,
        revisions=dict(main=MAIN, branch=BRANCH),
        rule='остановка на четвёртом шаге не засчитывается как предотвращение',
        units_all_five_total=sum(r['units_all_five'] or 0 for r in rows),
        rows_all_five_not_recounted=sum(r['units_all_five'] is None for r in rows),
        extra_not_complete_by_step4_total={n: sum(q.get('extra_not_complete_by_step4', 0)
                                               for q in cl[n]['policies'].values())
                                           for n in sorted(cl)},
        rows=rows,
        not_examined=NOT_EXAMINED,
        recount=dict(closed_loop=cl, article4_lab=lb),
    )


def dump(obj):
    return (json.dumps(obj, ensure_ascii=False, sort_keys=True, indent=1) + '\n').encode('utf-8')


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True, help='repository root (worktree of main 727989b7)')
    ap.add_argument('--out', help='write the recount JSON here')
    ap.add_argument('--check', help='recompute and compare byte for byte with this JSON')
    a = ap.parse_args(argv)
    data = dump(build(a.root))
    if a.check:
        if Path(a.check).read_bytes() != data:
            print('DIFFERENT')
            return 1
        print('OK')
        return 0
    if a.out:
        Path(a.out).write_bytes(data)
    else:
        sys.stdout.buffer.write(data)
    return 0


if __name__ == '__main__':
    sys.exit(main())
