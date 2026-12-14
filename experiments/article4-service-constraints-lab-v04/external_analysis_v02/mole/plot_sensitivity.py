#!/usr/bin/env python3
"""Draw finite-corpus MOLE sensitivity summaries; no confidence intervals inferred."""
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / 'results'
d = json.loads((RESULTS / 'analysis_result.json').read_text())
plt.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 10,
                     'svg.fonttype': 'none', 'axes.spines.top': False,
                     'axes.spines.right': False})
fig, axs = plt.subplots(1, 2, figsize=(11.5, 4.7), gridspec_kw={'width_ratios': [1.32, 1]})
models = [('gpt53', 'GPT-5.3'), ('kimi_k26', 'Kimi-K2.6'),
          ('deepseek_v4_flash', 'DeepSeek-V4\nFlash'), ('qwen36_27b', 'Qwen3.6\n27B')]
x = np.arange(len(models)); width = .34
raw = [100*d['by_corpus'][m+'_single_day']['executed_fraction'] for m, _ in models]
solo = [100*d['by_corpus'][m+'_single_day']['solo']['executed_fraction'] for m, _ in models]
colors = ['#7A869A', '#2D6D9F']
axs[0].bar(x-width/2, raw, width, color=colors[0], label='Все опубликованные метки')
axs[0].bar(x+width/2, solo, width, color=colors[1], label='Только отдельные цели (solo)')
for k, vals in enumerate([raw, solo]):
    for i, v in enumerate(vals):
        axs[0].text(x[i]+(-1 if k==0 else 1)*width/2, v+1.5, f'{v:.1f}',
                    ha='center', va='bottom', fontsize=9)
axs[0].set_xticks(x, [label for _, label in models])
axs[0].set_ylim(0, 105)
axs[0].set_ylabel('Доля опубликованных меток executed, %')
axs[0].set_title('А. Состав корпусов single_day', loc='left', fontweight='bold')
axs[0].legend(loc='upper left', bbox_to_anchor=(0, -.19), frameon=False, fontsize=9)
sel = [r for r in d['confidence_selection']
       if r['scope']=='all_published_labels' and r['minimum_publisher_judge_confidence'] in [.8, .95, 1.0]]
vals = [100*r['executed_fraction'] for r in sel]
axs[1].bar(np.arange(3), vals, .60, color='#397E78')
for i, (v, r) in enumerate(zip(vals, sel)):
    axs[1].text(i, v+1.6, f'{v:.2f}%\n{r["executed"]}/{r["rows"]}',
                ha='center', va='bottom', fontsize=9)
axs[1].set_xticks(np.arange(3), ['Без отбора', 'Не ниже 0,95', 'Ровно 1,00'])
axs[1].set_ylim(0, 112)
axs[1].set_title('Б. Отбор по уверенности разметчика', loc='left', fontweight='bold')
axs[1].set_xlabel('Уверенность выставлена после просмотра результата')
for ax in axs:
    ax.set_axisbelow(True)
    ax.yaxis.grid(True, color='#E4E7EB', linewidth=.7)
fig.text(.01, .01, 'Описательные доли в закреплённых данных. Не измерение эффекта MTD и не точность разметчика.',
         fontsize=9, color='#333333')
fig.subplots_adjust(left=.075, right=.985, top=.88, bottom=.26, wspace=.26)
out=RESULTS/'figures'; out.mkdir(exist_ok=True)
for suffix in ['png', 'svg']:
    fig.savefig(out/f'mole_sensitivity.{suffix}', dpi=200, bbox_inches='tight', facecolor='white')
print(out/'mole_sensitivity.png')

# A4 report version: at 17 cm display width, 11.5–12 pt source text remains
# readable. Keep the methodological qualification in the report caption.
plt.rcParams.update({'font.size': 11.5, 'axes.titlesize': 12,
                     'axes.labelsize': 11.5, 'xtick.labelsize': 11.5,
                     'ytick.labelsize': 11.5})
fig_a4, axes_a4 = plt.subplots(2, 1, figsize=(7.4, 7.8))
top, bottom = axes_a4
top.bar(x-width/2, raw, width, color=colors[0], label='Все опубликованные метки')
top.bar(x+width/2, solo, width, color=colors[1], label='Только отдельные цели (solo)')
for k, values in enumerate([raw, solo]):
    for i, value in enumerate(values):
        top.text(x[i]+(-1 if k==0 else 1)*width/2, value+1.6,
                 f'{value:.1f}', ha='center', va='bottom', fontsize=11.5)
top.set_xticks(x, [label for _, label in models])
top.set_ylim(0, 105)
top.set_ylabel('Доля меток executed, %')
top.set_title('А. Состав корпусов single_day', loc='left', fontweight='bold', pad=12)
top.legend(loc='upper left', bbox_to_anchor=(0, -.26),
           borderaxespad=0, frameon=False, fontsize=11)
bottom.bar(np.arange(3), vals, .60, color='#397E78')
for i, (value, row) in enumerate(zip(vals, sel)):
    bottom.text(i, value+1.8,
                f'{value:.2f}%\n{row["executed"]}/{row["rows"]}',
                ha='center', va='bottom', fontsize=11.5)
bottom.set_xticks(np.arange(3), ['Без отбора', 'Не ниже 0,95', 'Ровно 1,00'])
bottom.set_ylim(0, 112)
bottom.set_ylabel('Доля меток executed, %')
bottom.set_title('Б. Отбор по уверенности разметчика', loc='left', fontweight='bold', pad=12)
bottom.set_xlabel('Порог уверенности разметчика', labelpad=10)
for axis in axes_a4:
    axis.set_axisbelow(True)
    axis.yaxis.grid(True, color='#E4E7EB', linewidth=.7)
fig_a4.subplots_adjust(left=.115, right=.985, top=.945, bottom=.08, hspace=.70)
for suffix in ['png', 'svg']:
    fig_a4.savefig(out/f'mole_sensitivity_a4.{suffix}', dpi=220,
                   bbox_inches='tight', facecolor='white')
print(out/'mole_sensitivity_a4.png')
