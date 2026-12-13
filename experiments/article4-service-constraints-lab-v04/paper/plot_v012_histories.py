"""Plot actual r06 challenge histories from the completed independent audit.

This editorial visualization performs no service operations or new inference.
It shows each observed choice; the frozen-control trace is not a counterfactual
service outcome for the monitored policy.
"""
from pathlib import Path
import json

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch

ROOT = Path(__file__).resolve().parent
AUDIT = ROOT.parent / 'r06/analysis_final'
OUT = ROOT / 'figures_v012'


def load(path):
    return json.loads(path.read_text(encoding='utf-8'))


def main():
    audit = load(AUDIT / 'summary.json')
    if not (audit.get('audit_passed') and audit.get('assigned_lifecycle_fully_accounted')):
        raise ValueError('Completed independent audit required')
    plt.rcParams.update({'font.family': 'DejaVu Serif', 'font.size': 11,
                         'axes.titlesize': 11, 'axes.labelsize': 11,
                         'svg.fonttype': 'none'})
    fig, axes = plt.subplots(2, 2, figsize=(7.1, 5.2), sharex=True, sharey=True)
    actions = {'a0': 0, 'aE': 1, 'aS': 2}
    labels = {'E_more': 'преимущество адреса', 'S_more': 'преимущество привязки'}
    for ci, cycle in enumerate((1, 2)):
        path = AUDIT / f'cycle{cycle:02d}/evaluation/episodes.json'
        rows = load(path) if path.exists() else []
        for fi, family in enumerate(('E_more', 'S_more')):
            ax = axes[ci, fi]
            ax.axvspan(1.75, 4.25, facecolor='#ededed', zorder=0)
            ax.set_title(f'Цикл {cycle}: {labels[family]}')
            ax.set_xlim(.65, 6.35)
            ax.set_ylim(-.3, 2.3)
            ax.set_xticks(range(1, 7))
            ax.set_yticks([0, 1, 2], [r'$a_0$', r'$a_E$', r'$a_S$'])
            ax.grid(axis='y', color='#d7d7d7', linewidth=.6)
            if ci == 1:
                ax.set_xlabel('Собственный шаг решения')
            if fi == 0:
                ax.set_ylabel('Исполненное действие')
            for policy, style, marker, color, offset in [
                    ('monitor', '-', 'o', '#111111', -.055),
                    ('frozen', '--', 's', '#666666', .055)]:
                subset = sorted([r for r in rows if r['family'] == family
                                 and r['mode'] == 'challenge' and r['policy'] == policy],
                                key=lambda r: r['trajectory_step'])
                if not subset:
                    continue
                if [r['trajectory_step'] for r in subset] != list(range(1, 7)):
                    raise ValueError('Incomplete plotted history')
                ax.plot([r['trajectory_step'] for r in subset],
                        [actions[r['action']] + offset for r in subset],
                        linestyle=style, marker=marker, markersize=5,
                        color=color, linewidth=1.5, zorder=3)
                for row in subset:
                    if row['mask_revoked']:
                        ax.scatter(row['trajectory_step'], actions[row['action']] + offset,
                                   s=130, facecolors='none', edgecolors='#a33122',
                                   linewidths=1.4, zorder=4)
            if not rows:
                ax.text(.5, .5, 'Проверка не начиналась', transform=ax.transAxes,
                        ha='center', va='center', fontsize=10)
    handles = [
        Line2D([0], [0], color='#111111', marker='o', label='С отзывом'),
        Line2D([0], [0], color='#666666', marker='s', linestyle='--', label='Без отзыва'),
        Line2D([0], [0], color='#a33122', marker='o', markerfacecolor='none',
               linestyle='none', markersize=10, label='Отзыв после окна'),
        Patch(facecolor='#ededed', label='Шаги назначения ожидания'),
    ]
    fig.legend(handles=handles, loc='upper center', bbox_to_anchor=(.5, 1.01),
               ncol=2, frameon=False, fontsize=10)
    fig.subplots_adjust(left=.10, right=.985, bottom=.12, top=.80, hspace=.45, wspace=.20)
    OUT.mkdir(exist_ok=True)
    for ext in ('png', 'svg'):
        fig.savefig(OUT / ('r06_histories.' + ext), dpi=350, facecolor='white',
                    bbox_inches='tight', pad_inches=.08)
    plt.close(fig)
    print(json.dumps({'source': 'completed independent r06 audit',
                      'figure': str(OUT / 'r06_histories.png')}))


if __name__ == '__main__':
    main()
