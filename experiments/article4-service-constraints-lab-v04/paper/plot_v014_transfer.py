"""Editorial figure for fixed-forecast transfer, without new measurements.

Read independently audited target qualification windows and the fixed source
table. No runner, service, controller or selector is imported. A missing stage
is never replaced by calibration or evaluation windows.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'r08/source_forecast.json'
ACTIONS = ('a0', 'aE', 'aS')
DEPENDENCIES = ('E', 'S', 'ES')


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def observations(evidence):
    total_path = evidence / 'analysis_final/summary.json'
    total = load(total_path)
    require(all(total.get(k) is True for k in ('audit_passed', 'raw_audit_passed',
                                              'raw_reconstruction_matches', 'assigned_lifecycle_fully_accounted')),
            'A completed independent audit is required.')
    transfer_path = evidence / 'transfer_audit.json'
    transfer = load(transfer_path)
    require(transfer.get('audit_passed') is True, 'The separate transfer audit must pass.')
    source = load(SOURCE)
    original = (SOURCE.parent / source['source_analysis_path']).resolve()
    require(sha(original) == source['source_analysis_sha256'], 'Source analysis hash changed.')
    original_summary = load(original)
    require(source['forecasts'] == original_summary['prospective_forecasts_from_raw']['reference'],
            'Fixed table differs from the original audit.')
    paths = [total_path, transfer_path, SOURCE, original]
    result = {}
    for cycle in (1, 2):
        key = f'cycle{cycle:02d}/qualification'
        status = total['stage_status'][key]
        if status['observed'] == 0:
            require(cycle == 2, 'The primary 18-window set was not observed; no transfer figure can be drawn.')
            continue
        summary_path = evidence / 'analysis_final' / key / 'summary.json'
        rows_path = evidence / 'analysis_final' / key / 'episodes.json'
        summary, rows = load(summary_path), load(rows_path)
        require(all(summary.get(k) is True for k in ('audit_passed', 'raw_audit_passed', 'raw_reconstruction_matches')),
                'Qualification does not have a complete independent audit.')
        require(status['observed'] == 18 and summary['windows'] == 18 and len(rows) == 18,
                'Qualification must contain all 18 assigned windows.')
        require(len({r['id'] for r in rows}) == 18 and all(r['valid_data'] is True for r in rows),
                'Duplicate or invalid observation.')
        require(all(r['cycle'] == cycle and r['policy'] == 'fixed' for r in rows),
                'Only this cycle’s fixed qualification windows may be plotted.')
        expected = Counter((a, d, rep) for a in ACTIONS for d in DEPENDENCIES for rep in (0, 1))
        actual = Counter((r['action'], r['dependency'], r['repeat']) for r in rows)
        require(actual == expected, 'Missing, duplicate or unassigned qualification cell.')
        for row in rows:
            require(row.get('context_match') is True, 'Do not graph unmatched context as numerical transfer.')
            require(isinstance(row.get('X'), list) and len(row['X']) == 4,
                    'Incomplete measurement vector.')
        paths.extend((summary_path, rows_path))
        result[cycle] = rows
    return result, source, paths


def render(rows_by_cycle, source, out):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D

    plt.rcParams.update({'font.family': 'DejaVu Serif', 'font.size': 11,
                         'axes.titlesize': 11, 'axes.labelsize': 11,
                         'svg.fonttype': 'none', 'svg.hashsalt': 'article4-v014-transfer'})
    fig, axes = plt.subplots(3, 1, figsize=(160 / 25.4, 176 / 25.4), sharex=True)
    metrics = [(0, 'а) Новые ошибки после решения', 'Число ошибок'),
               (1, 'б) Задержка успешных операций', 'p95, мс'),
               (3, 'в) Время подтверждённой готовности', 'Время, с')]
    for ax, (j, title, ylabel) in zip(axes, metrics):
        values = []
        undefined = 0
        for k, action in enumerate(ACTIONS):
            bound = source['forecasts'][action][j]
            values.append(bound)
            ax.hlines(bound, k - .37, k + .37, color='#444444', linestyles='--', linewidth=1.5, zorder=2)
            for cycle, rows in rows_by_cycle.items():
                selected = sorted((r for r in rows if r['action'] == action),
                                  key=lambda r: (DEPENDENCIES.index(r['dependency']), r['repeat']))
                positions = [k + (-.27 if cycle == 1 else .03) + .048 * i for i in range(6)]
                for x, row in zip(positions, selected):
                    v = row['X'][j]
                    if type(v) not in (int, float) or not math.isfinite(v):
                        undefined += 1
                        continue
                    values.append(v)
                    ax.scatter(x, v, s=22, marker='o' if cycle == 1 else 's',
                               facecolors='#111111' if cycle == 1 else 'white',
                               edgecolors='#111111', linewidths=.9, zorder=3)
        maximum = max(values, default=0)
        ax.set_ylim(-.04 * (maximum or 1), 1.13 * (maximum or 1))
        ax.set_title(title, pad=5)
        ax.set_ylabel(ylabel)
        ax.set_xlim(-.52, 2.52)
        ax.set_xticks(range(3), [r'$a_0$', r'$a_E$', r'$a_S$'])
        ax.tick_params(axis='x', labelbottom=True)
        ax.grid(axis='y', color='#d7d7d7', linewidth=.6, zorder=0)
        if undefined:
            ax.text(.99, .98, f'Неопределённых значений: {undefined}', transform=ax.transAxes,
                    ha='right', va='top', fontsize=9)
    handles = [Line2D([0], [0], linestyle='none', marker='o', color='#111111', label='Основной набор'),
               Line2D([0], [0], linestyle='none', marker='s', markerfacecolor='white', color='#111111',
                      label='Вторичный набор'),
               Line2D([0], [0], linestyle='--', color='#444444', label=r'Исходная $U_{\mathrm{src}}$')]
    if 2 not in rows_by_cycle:
        handles.pop(1)
    legend = fig.legend(handles=handles, loc='upper center', bbox_to_anchor=(.51, .998),
                        ncol=1, frameon=False, labelspacing=.3, fontsize=10)
    footer = fig.text(.51, .018,
                     'По шесть назначенных наблюдений на действие в каждом наборе.\n'
                     'Положения точек разделяют совпадения; линии — фиксированные прогнозы.\n'
                     'CPU ограничен 100% по определению и на рисунке не показан.',
                     ha='center', va='bottom', fontsize=9, linespacing=1.2)
    fig.subplots_adjust(left=.16, right=.985, bottom=.14, top=.83, hspace=.5)
    fig.canvas.draw()
    renderer = fig.canvas.get_renderer()
    artists = [legend, footer]
    for ax in axes:
        artists.extend([ax.title, ax.yaxis.label, *ax.get_xticklabels(), *ax.get_yticklabels()])
    for artist in artists:
        box = artist.get_window_extent(renderer)
        require(box.x0 >= -.5 and box.y0 >= -.5 and box.x1 <= fig.bbox.x1 + .5 and box.y1 <= fig.bbox.y1 + .5,
                'Figure text would be clipped; export stopped.')
    out.mkdir(parents=True, exist_ok=True)
    for suffix in ('png', 'svg'):
        fig.savefig(out / ('r08_transfer.' + suffix), dpi=350, facecolor='white', bbox_inches=None)
    plt.close(fig)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--evidence', type=Path, required=True)
    p.add_argument('--out', type=Path, default=HERE / 'figures_v014')
    args = p.parse_args()
    rows, source, paths = observations(args.evidence.resolve())
    render(rows, source, args.out)
    manifest = {'source': 'completed independent target qualification and transfer audits',
                'observations_by_set': {str(k): len(v) for k, v in rows.items()},
                'source_forecast_sha256': sha(SOURCE),
                'inputs': {str(path): sha(path) for path in paths}, 'physical_windows_created': 0}
    (args.out / 'r08_transfer_sources.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(manifest, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
