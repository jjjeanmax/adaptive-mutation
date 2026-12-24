"""Print the table of section B5 of REPORT.md from AGGREGATES.json only (nothing typed by hand). Synthetic.

Run: python -I -B table63.py OUT_MD
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAMES = {'complete': 'полный', 'negative_control': 'отрицательный контроль',
         'receipt_dropped_t3_w3': 'потеря квитанции t3 w3', 'stub_partial_t3_w3': 'заглушка, строка t3 w3 оборвана'}
FLAGS = ('eof_before_last_window', 'partial_reply_line', 'invalid_reply_line', 'reply_timeout', 'input_refused',
         'consumer_closed_first', 'killed_at_stop')


def name(s):
    if s in NAMES:
        return NAMES[s]
    _, mode, _, w = s.split('_')
    return '%s перед %s' % (mode, w)


def cell(c):
    return '%s %d/%d, %s%s' % (c['status'], c['timely_lower'], c['n'], c['conclusion'],
                               ' [%s]' % ', '.join(c['open']) if c['open'] else '')


a = json.loads((HERE / 'AGGREGATES.json').read_bytes())
lines = ['| Вариант | Прогон | Квитанций | Разрыв блока (сигналы) | q0 ordered со сверкой | q0 ordered без сверки | '
         'stream_lost | Нарушения | Отказы по доступности (estimator / channel: блоки, окна) | q0 background со сверкой |',
         '|---|---|---|---|---|---|---|---|---|---|']
for v in ('tail', 'inner'):
    for s in a['harness_runs'][v]['scenarios']:
        s8 = s['score8']
        assert s8['other_fields_equal'] is True and s8['without_stream_rc'] == 0, s['scenario']
        st = s8['stream']
        brk = []
        for b in st['blocks']:
            if b['interruption']:
                g = b['signals']
                brk.append('%s: %s; код %s%s' % (b['block'], b['interruption'], g['returncode'],
                                                 ''.join(', ' + f for f in FLAGS if g[f])))
        viol = '; '.join('задача %d: %s с окна %d%s' % (
            x['task_index'], x['kind'], x['first_missing'],
            ' (вне хвоста %s)' % ', '.join('q%s: %d' % kv for kv in x['non_tail_labelled'].items())
            if x['non_tail_labelled'] else '') for x in st['violations'])
        av = st['availability']['u1']['ordered']
        assert av == st['availability']['u1']['background']
        lines.append('| %s | %s | %d | %s | %s | %s | %d | %s | %d (%d, %d / %d, %d) | %s |' % (
            v, name(s['scenario']), s['receipts'], '; '.join(brk) or 'нет', cell(s8['cells']['ordered']['0']),
            cell(s8['cells_without_stream']['ordered']['0']), s8['cells']['ordered']['0']['stream_lost'],
            viol or 'нет', av['failures'], av['estimator']['blocks'], av['estimator']['windows'],
            av['channel']['blocks'], av['channel']['windows'], cell(s8['cells']['background']['0'])))
Path(sys.argv[1]).write_bytes(('\n'.join(lines) + '\n').encode('utf-8'))
