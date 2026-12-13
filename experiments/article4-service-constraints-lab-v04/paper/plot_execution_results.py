"""Publication figure from the frozen independently analysed execution series."""

from pathlib import Path
import csv
import hashlib
import json

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import FuncFormatter

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / 'analysis' / 'evaluation' / 'episodes.csv'
SUMMARY = SOURCE.with_name('summary.json')
OUT = ROOT / 'figures_v07'
OUT.mkdir(exist_ok=True)

rows = list(csv.DictReader(SOURCE.open(encoding='utf-8', newline='')))
summary = json.loads(SUMMARY.read_text())
assert len(rows) == 72 == summary['overall']['windows']
assert all(row['valid_data'] == 'True' for row in rows)

policies = ['full', 'no_limits', 'keep']
dependencies = ['E', 'S', 'ES']
pairs = []
for dependency in dependencies:
    pair = {
        row['policy']: row for row in rows
        if row['load'] == 'higher'
        and row['limits_profile'] == 'strict'
        and row['family'] == 'S_more'
        and row['dependency'] == dependency
    }
    assert set(pair) == set(policies)
    assert all(float(row['limit_new_errors']) == 4 for row in pair.values())
    assert pair['full']['action'] == 'aE' and pair['no_limits']['action'] == 'aS'
    pairs.append(pair)

overshoots = [row for row in rows if float(row['X_sampled_cpu_pct']) > float(row['U_sampled_cpu_pct'])]
assert len(overshoots) == 3
assert summary['overall']['forecast_coverage']['all_windows']['per_metric']['sampled_cpu_pct'] == 3

plt.rcParams.update({
    'font.family': 'Liberation Serif',
    'font.size': 11,
    'svg.fonttype': 'none',
    'mathtext.fontset': 'stix',
    'axes.linewidth': 0.8,
    'xtick.labelsize': 10.5,
    'ytick.labelsize': 10.5,
})

fig, (left, right) = plt.subplots(1, 2, figsize=(7.1, 4.0), gridspec_kw={'width_ratios': [1, 1.08]})
fig.subplots_adjust(left=0.075, right=0.985, top=0.87, bottom=0.20, wspace=0.34)

width = 0.32
x = list(range(3))
full = [int(pair['full']['X_new_errors']) for pair in pairs]
control = [int(pair['no_limits']['X_new_errors']) for pair in pairs]
b1 = left.bar([v-width/2 for v in x], full, width, color='#4f4f4f', edgecolor='#222222', linewidth=.6,
              label=r'Полный ($a_E$)', zorder=3)
b2 = left.bar([v+width/2 for v in x], control, width, color='#c8c8c8', edgecolor='#555555', linewidth=.6,
              label=r'Без пределов ($a_S$)', zorder=3)
limit_line = left.axhline(4, linestyle=(0,(4,3)), color='#333333', linewidth=1.0, label='Предел 4', zorder=2)
for bar in list(b1) + list(b2):
    left.text(bar.get_x()+bar.get_width()/2, bar.get_height()+.10,
              str(int(bar.get_height())), ha='center', va='bottom', fontsize=10.5)
left.set_title('а) Ошибки после решения', fontsize=11, pad=10)
left.set_ylabel(r'Новые ошибки $X_1$, операции', fontsize=11)
left.set_xlabel('Зависимость в парном блоке', fontsize=10.5, labelpad=8)
left.set_xticks(x, [r'$E$', r'$S$', r'$ES$'])
left.set_yticks(range(0, 8))
left.set_ylim(0, 7.7)
left.set_xlim(-.60, 2.60)
left.legend(handles=[b1, b2, limit_line], loc='upper right', frameon=False, fontsize=9.5,
            handlelength=1.5, labelspacing=.3, borderaxespad=.2)

policy_names = ['Полный\n24 окна', 'Без пределов\n24 окна', 'Сохранение\n24 окна']
ratio_records = []
for group_x, policy in enumerate(policies):
    group = sorted((row for row in rows if row['policy'] == policy), key=lambda row: int(row['block']))
    assert len(group) == 24
    # Deterministic horizontal offsets show individual windows; there is no
    # change to a vertical data coordinate and no random jitter.
    for rank, row in enumerate(group):
        ratio = float(row['X_sampled_cpu_pct']) / float(row['U_sampled_cpu_pct'])
        offset = ((rank * 7) % 24 - 11.5) / 11.5 * .18
        px = group_x + offset
        above = ratio > 1
        right.scatter([px], [ratio], s=30 if above else 21,
                      marker='D' if above else 'o',
                      facecolors='#111111' if above else 'white',
                      edgecolors='#111111' if above else '#646464', linewidths=.7, zorder=4 if above else 3)
        if above:
            right.annotate(f'{ratio:.2f}'.replace('.', ','), xy=(px, ratio),
                           xytext=(5, 6), textcoords='offset points', ha='left', va='bottom', fontsize=9.5)
        ratio_records.append({
            'id': row['id'], 'policy': policy, 'block': int(row['block']),
            'X3': float(row['X_sampled_cpu_pct']),
            'U3': float(row['U_sampled_cpu_pct']), 'ratio': ratio,
            'forecast_exceeded': above,
        })

right.axhline(1, linestyle=(0,(4,3)), color='#333333', linewidth=1.0, zorder=2)
right.set_title('б) Проверка прогноза CPU', fontsize=11, pad=10)
right.set_ylabel(r'Отношение $X_3/U_3$', fontsize=11)
right.set_xticks(range(3), policy_names)
right.set_yticks([0, .5, 1, 1.5, 2, 2.5])
right.yaxis.set_major_formatter(FuncFormatter(lambda value, _: f'{value:g}'.replace('.', ',')))
right.set_xlim(-.45, 2.50)
right.set_ylim(0, 2.75)
right.legend(handles=[
    Line2D([0],[0],color='#333333',linestyle=(0,(4,3)),linewidth=1,label=r'$X_3=U_3$'),
    Line2D([0],[0],color='none',marker='D',markerfacecolor='#111111',markeredgecolor='#111111',
           markersize=4.5,label='Превышение: 3 из 72'),
], loc='upper right', frameon=False, fontsize=9.5, handlelength=1.4, labelspacing=.35, borderaxespad=.2)

for ax in (left, right):
    ax.spines[['top','right']].set_visible(False)
    ax.tick_params(direction='out', length=3, width=.7)
    ax.grid(axis='y', color='#dddddd', linewidth=.5, zorder=0)
    ax.set_axisbelow(True)

for suffix in ['png', 'svg']:
    fig.savefig(OUT/f'execution_results.{suffix}', dpi=300, bbox_inches='tight', pad_inches=.06, facecolor='white')
plt.close(fig)

caption = (
    'Рисунок — Результаты исполнения мутаций: а) число новых ошибок в трёх парных блоках '
    'при повышенной нагрузке, строгих пределах и семействе с преимуществом сервисной мутации; '
    'каждый столбец соответствует одному окну, пунктир показывает допуск четырёх ошибок; '
    'б) отношение измеренного максимума дискретных отсчётов загрузки процесса к замороженному '
    'верхнему прогнозу во всех 72 окнах, по 24 на вариант. Ромбами отмечены три превышения '
    'прогноза; они не сопровождались превышением установленного предела загрузки.'
)
record = {
    'episodes_csv_sha256': hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
    'summary_json_sha256': hashlib.sha256(SUMMARY.read_bytes()).hexdigest(),
    'caption_ru': caption,
    'left_pairs': [
        {'dependency': dep, 'block': int(pair['full']['block']),
         'full': {'id': pair['full']['id'], 'action': pair['full']['action'], 'X1': int(pair['full']['X_new_errors'])},
         'no_limits': {'id': pair['no_limits']['id'], 'action': pair['no_limits']['action'], 'X1': int(pair['no_limits']['X_new_errors'])},
         'limit': 4}
        for dep,pair in zip(dependencies,pairs)
    ],
    'right_points': ratio_records,
    'cpu_overshoots': [
        {**{key: row[key] for key in ['id','policy','action','load','limits_profile','family','dependency']},
         'X3': float(row['X_sampled_cpu_pct']), 'U3': float(row['U_sampled_cpu_pct']),
         'ratio': float(row['X_sampled_cpu_pct']) / float(row['U_sampled_cpu_pct']),
         'limit_cpu': float(row['limit_sampled_cpu_pct'])}
        for row in overshoots
    ],
}
(OUT/'execution_results_values.json').write_text(json.dumps(record, ensure_ascii=False, indent=2)+'\n')
print(caption)
print('Saved PNG, SVG, exact values JSON in', OUT)
