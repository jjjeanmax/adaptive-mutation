"""Render the two panels directly from the previously frozen article 1 logs."""
import argparse
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import subprocess
from zipfile import ZipFile

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from verify_article1_v2_73 import PIN, SOURCE, check, recount


def render(pairs, output):
    plt.rcParams.update({'font.family':'DejaVu Sans', 'pdf.fonttype':42, 'font.size':9,
                         'svg.fonttype':'path', 'axes.linewidth':0.55})
    fig = plt.figure(figsize=(7.1, 4.12))
    labels = ['Сохранённый адрес', 'Обновление после неудачи',
              'Обновление перед запросом', 'Через шлюз']
    ink, gray = '#172c3c', '#475561'
    for k,title in enumerate(('а   Исследуемый клиент', 'б   Штатный клиент')):
        ax = fig.add_axes([.337, .60-.433*k, .505, .252])
        rows = pairs[4*k:4*(k+1)]
        step = 25 if k==0 else 1
        color = '#144666' if k==0 else '#893d19'
        ax.set_title(title, fontsize=10, color=ink, loc='left', fontweight='bold', pad=9)
        if k == 0:
            ax.text(-.034,1.128,'Способ первого клиента', transform=ax.transAxes,
                    color=gray,fontsize=8,ha='right')
        ax.text(1.07,1.128,'D, п. п.',transform=ax.transAxes,color=gray,fontsize=8)
        ax.set_xlim(0,100 if k==0 else 5.2)
        ax.set_xticks(range(0,101 if k==0 else 6,step))
        ax.set_ylim(-.48,3.48)
        ax.set_yticks(range(4),labels[::-1])
        ax.tick_params(length=0, pad=5, colors=ink, labelsize=8.4)
        ax.grid(axis='x', color='#d2dbe1',linewidth=.65)
        ax.set_axisbelow(True)
        ax.spines[['left','right','top']].set_visible(False)
        ax.spines['bottom'].set_color('#9da8b0')
        for y,(x,lo,hi) in enumerate(rows[::-1]):
            ax.plot([lo/12,hi/12],[y,y], color=color, lw=1.35,
                    marker='|', markersize=6.2, clip_on=False)
            ax.plot(x/12,y,'o' if k==0 else 's', color=color,markersize=4.4,clip_on=False)
            ax.text(1.185,y,f'{x/12:.2f}'.replace('.',','),color=ink,fontsize=9,
                    transform=ax.get_yaxis_transform(),ha='right',va='center')
    fig.text(.028,.033, 'Штатный клиент всегда работал через шлюз. Шкалы панелей различаются.',
             color=gray, fontsize=8)
    for ext in ('.pdf','.svg','.png'):
        fig.savefig(output.with_suffix(ext), dpi=500, facecolor='white')
    plt.close(fig)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path, help='Output stem, without extension')
    args = parser.parse_args()
    data = subprocess.check_output(['git', 'show', SOURCE], cwd=Path(__file__).parent)
    check(sha256(data).hexdigest()==PIN)
    with ZipFile(BytesIO(data)) as archive:
        render(recount(archive), args.output)
