"""Build Article 5 passive research results; no live experiments."""
from __future__ import annotations

import csv
import json
import re
import subprocess
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Cm, Pt, RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
NAME = 'article5_stage2_results'


def element(tag, **attrs):
    n = OxmlElement(tag)
    for k, v in attrs.items():
        n.set(qn(k), str(v))
    return n


def math_run(value):
    n = element('m:r')
    p = element('w:rPr')
    p.append(element('w:rFonts', **{'w:ascii': 'Cambria Math', 'w:hAnsi': 'Cambria Math'}))
    n.append(p)
    t = element('m:t'); t.text = value; n.append(t)
    return n


def fill(parent, values):
    if not isinstance(values, (tuple, list)): values = [values]
    for v in values: parent.append(math_run(v) if isinstance(v, str) else v)
    return parent


def sub(base, suffix):
    n = element('m:sSub')
    n.append(fill(element('m:e'), base)); n.append(fill(element('m:sub'), suffix))
    return n


def sup(base, suffix):
    n = element('m:sSup')
    n.append(fill(element('m:e'), base)); n.append(fill(element('m:sup'), suffix))
    return n


def frac(a, b):
    n = element('m:f')
    n.append(fill(element('m:num'), a)); n.append(fill(element('m:den'), b))
    return n


def total(values, lower, upper=''):
    n = element('m:nary'); p = element('m:naryPr')
    p.append(element('m:chr', **{'m:val': '∑'})); p.append(element('m:limLoc', **{'m:val': 'undOvr'}))
    if not upper: p.append(element('m:supHide', **{'m:val': '1'}))
    n.append(p); n.append(fill(element('m:sub'), lower)); n.append(fill(element('m:sup'), upper))
    n.append(fill(element('m:e'), values)); return n


def equation(key):
    if key == 'paired':
        return [sub('d', 'i'), ' = ', sup(sub('T', 'i'), 'π'), ' − ', sup(sub('T', 'i'), 'π₀'),
                ',    d̄ = ', frac('1', 'n'), total(sub('d', 'i'), 'i=1', 'n'), '.']
    if key == 'coverage':
        return [sub('Ĉ', 'πv'), ' = ', frac(sub('C', 'πv'), [sub('C', 'πv'), ' + ', sub('E', 'πv')]), ',    ', sub('C', 'πv'), ' + ', sub('E', 'πv'), ' > 0.']
    if key == 'terminal':
        return [sup(sub('Y', 'i'), 'π'), '(T) ∈ {1, 0, ?},    0 ≤ t ≤ T.']
    if key == 'missing':
        return [frac('s', 'N'), ' ≤ ', sub('p', 'goal'), ' ≤ ', frac('s + m', 'N'), '.']
    raise ValueError(key)


def text_runs(p, text):
    for chunk in re.split(r'(\*\*.*?\*\*)', text):
        bold = chunk.startswith('**') and chunk.endswith('**')
        run = p.add_run(chunk[2:-2] if bold else chunk)
        if bold: run.bold = True


def setup(doc):
    s = doc.sections[0]
    s.page_width = Cm(21); s.page_height = Cm(29.7)
    s.left_margin = Cm(2.2); s.right_margin = Cm(2.2)
    s.top_margin = Cm(2.0); s.bottom_margin = Cm(2.0)
    for name in ['Normal', 'Title', 'Subtitle', 'Heading 1', 'Heading 2', 'Caption']:
        st = doc.styles[name]; st.font.name = 'Times New Roman'; st.font.color.rgb = RGBColor(0,0,0)
        for rf in st.element.xpath('.//w:rFonts'):
            for attr in ['w:asciiTheme','w:hAnsiTheme','w:eastAsiaTheme','w:cstheme']:
                rf.attrib.pop(qn(attr), None)
    st = doc.styles['Normal']; st.font.size = Pt(11.5)
    st.paragraph_format.line_spacing = 1.08; st.paragraph_format.space_after = Pt(5)
    st.paragraph_format.widow_control = True
    st = doc.styles['Title']; st.font.size = Pt(19); st.paragraph_format.space_after = Pt(9)
    for border in st.element.xpath('./w:pPr/w:pBdr/w:bottom'): border.set(qn('w:val'), 'nil')
    doc.styles['Subtitle'].font.size = Pt(13)
    for name, size in [('Heading 1', 14), ('Heading 2', 12)]:
        st = doc.styles[name]; st.font.size = Pt(size); st.font.bold = True
        st.paragraph_format.keep_with_next = True
        st.paragraph_format.space_before = Pt(11); st.paragraph_format.space_after = Pt(6)
    doc.styles['Caption'].font.size = Pt(10); doc.styles['Caption'].font.italic = False
    h = s.header.paragraphs[0]; h.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    h.add_run('Статья 5 · Результаты исследования, этап 2').font.size = Pt(9)
    f = s.footer.paragraphs[0]; f.alignment = WD_ALIGN_PARAGRAPH.CENTER
    f._p.append(element('w:fldSimple', **{'w:instr': 'PAGE'}))
    doc.core_properties.title = 'Статья 5: результаты исследования и проверяемые основания выводов'
    doc.core_properties.subject = 'Пассивный аудит исходов, прогнозов и сравнения политик'
    doc.core_properties.author = ''


def table(doc, rows):
    widths = {2:[5.1,11.5],3:[3.4,6.6,6.6],5:[5.0,2.4,3.0,3.0,3.2]}[len(rows[0])]
    t = doc.add_table(rows=0, cols=len(rows[0])); t.autofit = False
    for col, w in zip(t.columns, widths): col.width = Cm(w)
    borders = element('w:tblBorders')
    for side in ['top','left','bottom','right','insideH','insideV']:
        borders.append(element('w:'+side, **{'w:val':'single','w:sz':'4','w:color':'D4DBE1'}))
    t._tbl.tblPr.append(borders)
    for ri, row in enumerate(rows):
        rr = t.add_row(); pr = rr._tr.get_or_add_trPr(); pr.append(element('w:cantSplit'))
        if ri == 0: pr.append(element('w:tblHeader'))
        for ci, txt in enumerate(row):
            c = rr.cells[ci]; c.width = Cm(widths[ci]); c.vertical_alignment = 0
            if ri == 0: c._tc.get_or_add_tcPr().append(element('w:shd', **{'w:fill':'EDF1F4'}))
            p = c.paragraphs[0]; p.paragraph_format.space_after = Pt(3); p.paragraph_format.space_before = Pt(3)
            p.paragraph_format.line_spacing = 1.02; p.paragraph_format.keep_with_next = ri == 0
            text_runs(p, txt)
            for r in p.runs: r.font.size = Pt(10); r.bold = ri == 0
    p = doc.add_paragraph(); p.paragraph_format.space_after = Pt(1); p.paragraph_format.line_spacing = .5


def figures():
    rows = list(csv.DictReader((ROOT/'policy_analysis/case_differences.csv').open()))
    rows = [r for r in rows if r['policy']=='PI_phase' and r['base']=='Prule']
    labels = {'C1_collect_mid':'C1 · collect_mid','C2_transition_unused':'C2 · transition_unused',
              'C3_pivot_in_use':'C3 · pivot_in_use','C4_transition_both':'C4 · transition_both',
              'C5_refresh_transition':'C5 · refresh_transition','C7_discovery_unused':'C7 · discovery_unused'}
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':10})
    fig,ax = plt.subplots(figsize=(8,4.2))
    for j,r in enumerate(rows):
        values = [1000*float(r[k]) for k in ['mean_goal_time_difference_s','median_goal_time_difference_s']]
        for offset,value,color in [(-.17,values[0],'#25475e'),(.17,values[1],'#ba934a')]:
            y = j+offset
            ax.barh(y,value,height=.28,color=color)
            ax.text(value+2.2 if value>=0 else value-2.2,y,f'{value:.2f}'.replace('.',','),
                    ha='left' if value>=0 else 'right',va='center',fontsize=8.5)
    ax.set_yticks(range(len(rows)), [labels[r['case']] for r in rows])
    ax.invert_yaxis(); ax.set_xlim(-19,229); ax.set_xlabel('Парная разность времени до цели, мс')
    ax.axvline(0,color='#86919a',linewidth=.8); ax.spines[['top','right','left']].set_visible(False)
    ax.grid(axis='x',alpha=.15); ax.set_axisbelow(True)
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(color='#25475e',label='Среднее'),Patch(color='#ba934a',label='Медиана')],
              frameon=False, loc='upper right')
    fig.tight_layout(); fig.savefig(HERE/'policy_heterogeneity.png',dpi=220); plt.close(fig)
    dot = '''digraph audit {
      graph [rankdir=TB, bgcolor="white", pad="0.16", nodesep="0.24", ranksep="0.38"];
      node [shape=box, style="rounded,filled", fillcolor="#f4f6f7", color="#607484", fontname="DejaVu Sans", fontsize=12, margin="0.16,0.12"];
      edge [color="#536372", arrowsize=0.7];
      assignments [label="Закреплённые назначения политик"];
      terminal [label="Конечные события\\nи полнота наблюдения"];
      chain [label="Оценка, решение\\nи квитанция исполнения"];
      forecast [label="Версия прогноза\\nи измерения"];
      y [label="Y = 1, 0 или неизвестно",fillcolor="#e3ece5"];
      c [label="Цепочка подтверждена\\nили неполна",fillcolor="#e8edf2"];
      f [label="Покрытие, превышение\\nили непроверенный случай",fillcolor="#e8edf2"];
      result [label="Сравнение с полным числом назначений\\nИзвестный Y сохраняется при сбое цепочки",fillcolor="#dfe9e1"];
      assignments -> terminal; assignments -> chain; assignments -> forecast;
      terminal -> y; chain -> c; forecast -> f;
      y -> result; c -> result; f -> result;
      {rank=same;terminal;chain;forecast}
      {rank=same;y;c;f}
    }'''
    (HERE/'evidence_accounting.dot').write_text(dot)
    subprocess.run(['dot','-Tpng','-Gdpi=180',str(HERE/'evidence_accounting.dot'),'-o',str(HERE/'evidence_accounting.png')],check=True)


def build():
    figures(); source = (HERE/(NAME+'.md')).read_text()
    assert '@@' not in source, 'Unresolved report marker'
    doc = Document(); setup(doc); lines=source.splitlines(); i=0; eqn=0; sources=False
    while i < len(lines):
        line=lines[i].strip(); i+=1
        if not line: continue
        if line.startswith('|'):
            raw=[line]
            while i<len(lines) and lines[i].strip().startswith('|'): raw.append(lines[i].strip()); i+=1
            rows=[[c.strip() for c in r.strip('|').split('|')] for r in raw]
            rows=[r for r in rows if not all(re.fullmatch(r'[-: ]+',c) for c in r)]
            table(doc,rows); continue
        if line.startswith('@figure '):
            name,caption=line[8:].split('|',1)
            p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER; p.paragraph_format.keep_with_next=True
            p.add_run().add_picture(str(HERE/name), width=Cm(16.0))
            text_runs(doc.add_paragraph(style='Caption'),caption); continue
        if line.startswith('@eq '):
            eqn+=1; p=doc.add_paragraph(); p.alignment=WD_ALIGN_PARAGRAPH.CENTER
            if len(doc.paragraphs)>1:doc.paragraphs[-2].paragraph_format.keep_with_next=True
            p._p.append(fill(element('m:oMath'),equation(line[4:]))); p.add_run('    ('+str(eqn)+')')
            continue
        if line.startswith('# '): p=doc.add_paragraph(style='Title'); line=line[2:]
        elif line.startswith('### '): p=doc.add_paragraph(style='Heading 2'); line=line[4:]
        elif line.startswith('## '):
            line=line[3:]; p=doc.add_paragraph(style='Subtitle' if line.startswith('Этап 2.') else 'Heading 1')
            if line=='Источники и проверяемые материалы': sources=True
        else: p=doc.add_paragraph()
        text_runs(p,line)
        if sources and re.match(r'^\[\d+\]',line):
            p.paragraph_format.line_spacing=1.0; p.paragraph_format.space_after=Pt(5)
            for r in p.runs:r.font.size=Pt(10)
    doc.save(HERE/(NAME+'.docx'))
    result={'paragraphs':len(doc.paragraphs),'tables':len(doc.tables),'display_equations':eqn,
            'native_math_objects':len(doc.element.body.xpath('.//m:oMath')),
            'figures':len(doc.inline_shapes),'source_words':len(source.split())}
    (HERE/'document_structure.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    print(json.dumps(result))


if __name__=='__main__': build()
