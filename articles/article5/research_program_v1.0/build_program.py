"""Build the research audit document and exact diagrams; no live experiments."""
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
from docx.opc.constants import RELATIONSHIP_TYPE as RT

ROOT = Path(__file__).resolve().parent
NAME = 'article5_research_program_v1.0'


def figures():
    data = list(csv.DictReader((ROOT/'forecast_policy_data/verified_transfer_metrics.csv').open()))
    data = [x for x in data if x['set']=='primary_transfer' and x['metric']=='latency_p95_ms']
    plt.rcParams.update({'font.family':'DejaVu Sans','font.size':11})
    fig,ax=plt.subplots(figsize=(7.1,3.55))
    x=range(len(data))
    upper=[float(r['upper']) for r in data]
    observed=[float(r['observed_maximum']) for r in data]
    ax.bar([i-.18 for i in x],upper,width=.35,color='#b9c9d6',label='Верхняя граница прогноза')
    ax.bar([i+.18 for i in x],observed,width=.35,color='#263f55',label='Максимальное наблюдение')
    for i,(u,v) in enumerate(zip(upper,observed)):
        ax.text(i-.18,u+.35,f'{u:.2f}'.replace('.',','),ha='center',fontsize=10)
        ax.text(i+.18,v+.35,f'{v:.2f}'.replace('.',','),ha='center',fontsize=10)
    ax.set_xticks(list(x),[r['action'] for r in data])
    ax.set_ylabel('p95 задержки, мс')
    ax.set_ylim(0,24)
    ax.spines[['top','right']].set_visible(False)
    ax.grid(axis='y',alpha=.2);ax.set_axisbelow(True)
    ax.legend(loc='upper center',bbox_to_anchor=(.5,1.19),ncol=1,frameon=False,fontsize=10)
    fig.tight_layout()
    fig.savefig(ROOT/'forecast_slack.png',dpi=220,bbox_inches='tight');plt.close(fig)
    dot=r'''digraph research {
      graph [rankdir=TB, bgcolor="white", pad="0.16", nodesep="0.28", ranksep="0.48"];
      node [shape=box, style="rounded,filled", fillcolor="#f4f6f7", color="#667582", fontname="DejaVu Sans", fontsize=12, margin="0.15,0.10"];
      edge [color="#536372", penwidth=1.2, arrowsize=0.7, fontname="DejaVu Sans", fontsize=10];
      observations [label="Доступные события\nи состояние служб"];
      estimator [label="Оцениватель\nМножество гипотез"];
      policy [label="Прогнозные границы\nи выбор действия"];
      executor [label="Проверка актуальности\nи применение"];
      system [label="Защищаемая система\nи штатные операции"];
      witness [label="Отдельный наблюдатель\nконечного состояния",fillcolor="#e7edf2"];
      record [label="Свидетельства исхода\nи полноты наблюдений",fillcolor="#e7edf2"];
      analysis [label="Анализ после фиксации решений\nИсход, качество, сравнение политик",fillcolor="#dfe9e1"];
      observations -> estimator -> policy -> executor -> system;
      system -> observations [label="новые события", constraint=false];
      system -> witness [label="независимое измерение"];
      witness -> record -> analysis;
      policy -> analysis [label="зафиксированный прогноз",style=dashed,constraint=false];
      executor -> analysis [label="журнал исполнения",style=dashed,constraint=false];
      {rank=same; observations; witness}
      {rank=same; estimator; record}
      {rank=same; system; analysis}
    }'''
    (ROOT/'observation_architecture.dot').write_text(dot)
    subprocess.run(['dot','-Tpng','-Gdpi=190',str(ROOT/'observation_architecture.dot'),'-o',str(ROOT/'observation_architecture.png')],check=True)


def el(tag, attrs=None):
    n=OxmlElement(tag)
    for k,v in (attrs or {}).items(): n.set(qn(k),str(v))
    return n


def mr(t):
    n=el('m:r'); rpr=el('w:rPr');rpr.append(el('w:rFonts',{'w:ascii':'Cambria Math','w:hAnsi':'Cambria Math'}));n.append(rpr)
    q=el('m:t');q.text=t;n.append(q);return n


def content(parent, vals):
    if not isinstance(vals,(list,tuple)): vals=[vals]
    for v in vals:parent.append(mr(v) if isinstance(v,str) else v)
    return parent


def script(base,sub=None,sup=None):
    n=el('m:sSubSup' if sub is not None and sup is not None else 'm:sSub' if sub is not None else 'm:sSup')
    content(elm:=el('m:e'),base);n.append(elm)
    if sub is not None:n.append(content(el('m:sub'),sub))
    if sup is not None:n.append(content(el('m:sup'),sup))
    return n


def frac(a,b):
    n=el('m:f');n.append(content(el('m:num'),a));n.append(content(el('m:den'),b));return n


def sum_(expr,lower='i=1',upper='n'):
    n=el('m:nary');pr=el('m:naryPr');pr.append(el('m:chr',{'m:val':'∑'}));pr.append(el('m:limLoc',{'m:val':'undOvr'}));n.append(pr)
    if not upper:pr.append(el('m:supHide',{'m:val':'1'}))
    n.append(content(el('m:sub'),lower));n.append(content(el('m:sup'),upper));n.append(content(el('m:e'),expr));return n


def eq_parts(key):
    if key=='outcome':return [script('Y','i','π'),' ∈ {0, 1, ?},    0 ≤ t ≤ T.']
    if key=='effect':return [script('Δ','Y'),' = ',frac('1','n'),sum_(['(',script('Y','i','баз'),' − ',script('Y','i','полн'),')']),'.']
    if key=='qos':return [script('Q',None,'π'),' = ',frac(script('N','good','π'),script('N','all','π')),'.']
    if key=='estimator':return [script('C','Ω'),' = ',frac('1','n'),sum_(['1{',script('s','i','ref'),' ∈ ',script('Ω','i'),'}']),',    ',script('W','Ω'),' = ',frac('1','n'),sum_(['|',script('Ω','i'),'|']),'.']
    if key=='coverage':return [script('C','joint'),' = ',frac('1','|I|'),sum_(['1{∀j: ',script('X','ij'),' ≤ ',script('U','ij'),'}'],lower='i∈I',upper=''),'.']
    if key=='slack':return [script('e','ij'),' = max(0, ',script('X','ij'),' − ',script('U','ij'),'),    ',script('w','ij'),' = max(0, ',script('U','ij'),' − ',script('X','ij'),').']
    if key=='binomial':return [script('L','n'),' = ',script('α',None,frac('1','n')),',    α = 0,05;    ',script('L','6'),' ≈ 0,607;    ',script('L','18'),' ≈ 0,847.']
    if key=='missing':return [frac('s','N'),' ≤ p ≤ ',frac('s + m','N'),'.']
    raise ValueError(key)


def hyperlink(p,text,url):
    link=el('w:hyperlink',{'r:id':p.part.relate_to(url,RT.HYPERLINK,is_external=True)})
    r=el('w:r');pr=el('w:rPr');pr.append(el('w:color',{'w:val':'193B61'}));r.append(pr)
    t=el('w:t');t.text=text;r.append(t);link.append(r);p._p.append(link)


def runs(p,text):
    for s in re.split(r'(\*\*.*?\*\*|https?://[^\s]+|N_good|N_all|C_Ω|W_Ω)',text):
        if not s:continue
        if s in {'N_good','N_all','C_Ω','W_Ω'}:
            a,b=s.split('_');p._p.append(content(el('m:oMath'),script(a,b)))
        elif s.startswith('http'):
            tail=''
            while s.endswith(('.', ';',',')):
                tail=s[-1]+tail;s=s[:-1]
            hyperlink(p,s,s)
            if tail:p.add_run(tail)
        else:
            bold=s.startswith('**') and s.endswith('**')
            r=p.add_run(s[2:-2] if bold else s)
            if bold:r.bold=True


def setup(doc):
    sec=doc.sections[0];sec.page_width=Cm(21);sec.page_height=Cm(29.7)
    sec.top_margin=Cm(2);sec.bottom_margin=Cm(2);sec.left_margin=Cm(2.4);sec.right_margin=Cm(2)
    sec.header_distance=Cm(.8);sec.footer_distance=Cm(.9)
    for name in ['Normal','Title','Subtitle','Heading 1','Heading 2','Heading 3','Caption','List Bullet','List Number']:
        st=doc.styles[name];st.font.name='Times New Roman';st.font.color.rgb=RGBColor(0,0,0)
        for rfonts in st.element.xpath('.//w:rFonts'):
            for attr in ['w:asciiTheme','w:hAnsiTheme','w:eastAsiaTheme','w:cstheme']:
                rfonts.attrib.pop(qn(attr),None)
    n=doc.styles['Normal'];n.font.size=Pt(12);n.paragraph_format.line_spacing=1.1;n.paragraph_format.space_after=Pt(5)
    n.paragraph_format.widow_control=True
    doc.styles['Title'].font.size=Pt(19);doc.styles['Title'].paragraph_format.space_after=Pt(8)
    for border in doc.styles['Title'].element.xpath('./w:pPr/w:pBdr/w:bottom'):border.set(qn('w:val'),'nil')
    doc.styles['Subtitle'].font.size=Pt(14);doc.styles['Subtitle'].font.italic=False
    for key,size in [('Heading 1',15),('Heading 2',13),('Heading 3',12)]:
        st=doc.styles[key];st.font.size=Pt(size);st.font.bold=True;st.paragraph_format.keep_with_next=True
        st.paragraph_format.space_before=Pt(12);st.paragraph_format.space_after=Pt(6)
    doc.styles['Caption'].font.size=Pt(10.5);doc.styles['Caption'].font.italic=False
    doc.styles['Caption'].paragraph_format.space_after=Pt(8)
    p=sec.header.paragraphs[0];p.alignment=WD_ALIGN_PARAGRAPH.RIGHT
    r=p.add_run('Статья 5. Проверка доказательств и программа исследования');r.font.size=Pt(9)
    p=sec.footer.paragraphs[0];p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    f=el('w:fldSimple',{'w:instr':'PAGE'});p._p.append(f)
    doc.core_properties.title='Статья 5: исследование адаптивной защиты'
    doc.core_properties.subject='Аудит доказательной базы, математическая постановка и программа сравнительной оценки'
    doc.core_properties.author=''


def table(doc,rows):
    t=doc.add_table(rows=0,cols=len(rows[0]));t.autofit=False
    widths={2:[6.5,10.1],3:[3.6,6.1,6.9],5:[5.5,2.7,3.0,2.7,2.7]}[len(rows[0])]
    for c,w in zip(t.columns,widths):c.width=Cm(w)
    pr=t._tbl.tblPr;borders=el('w:tblBorders')
    for side in ['top','left','bottom','right','insideH','insideV']:borders.append(el('w:'+side,{'w:val':'single','w:sz':'4','w:color':'D9D9D9'}))
    pr.append(borders)
    for ri,row in enumerate(rows):
        rr=t.add_row();trpr=rr._tr.get_or_add_trPr();trpr.append(el('w:cantSplit'))
        if ri==0:trpr.append(el('w:tblHeader'))
        for ci,txt in enumerate(row):
            c=rr.cells[ci];c.width=Cm(widths[ci]);c.vertical_alignment=0
            tcpr=c._tc.get_or_add_tcPr();mar=el('w:tcMar')
            for k,v in [('top','70'),('bottom','70'),('left','85'),('right','85')]:mar.append(el('w:'+k,{'w:w':v,'w:type':'dxa'}))
            tcpr.append(mar)
            if ri==0:tcpr.append(el('w:shd',{'w:fill':'EDF0F2'}))
            p=c.paragraphs[0];p.paragraph_format.space_after=Pt(0);p.paragraph_format.line_spacing=1.02
            p.paragraph_format.keep_with_next=(ri==0);runs(p,txt)
            for r in p.runs:r.font.size=Pt(10.5);r.font.bold=(ri==0)
    doc.add_paragraph().paragraph_format.space_after=Pt(1)


def build():
    figures();doc=Document();setup(doc)
    lines=(ROOT/(NAME+'.md')).read_text().splitlines();i=0;eqn=0;source=False
    while i<len(lines):
        l=lines[i].strip();i+=1
        if not l:continue
        if l.startswith('|'):
            data=[l]
            while i<len(lines) and lines[i].strip().startswith('|'):data.append(lines[i].strip());i+=1
            rows=[[v.strip() for v in x.strip('|').split('|')] for x in data]
            rows=[r for r in rows if not all(re.fullmatch(r'[-: ]+',v) for v in r)]
            table(doc,rows);continue
        if l.startswith('@figure '):
            f,cap=l[len('@figure '):].split('|',1)
            p=doc.add_paragraph();p.alignment=WD_ALIGN_PARAGRAPH.CENTER;p.paragraph_format.keep_with_next=True
            width=14.5 if 'forecast' in f else 15.0
            p.add_run().add_picture(str(ROOT/f.strip()),width=Cm(width))
            runs(doc.add_paragraph(style='Caption'),cap.strip());continue
        if l.startswith('@eq '):
            eqn+=1;key=l[4:].strip();p=doc.add_paragraph();p.alignment=WD_ALIGN_PARAGRAPH.CENTER
            if len(doc.paragraphs)>1:doc.paragraphs[-2].paragraph_format.keep_with_next=True
            p.paragraph_format.space_before=Pt(4);p.paragraph_format.space_after=Pt(8)
            m=content(el('m:oMath'),eq_parts(key));p._p.append(m);r=p.add_run('    ('+str(eqn)+')');r.font.size=Pt(11)
            continue
        if l.startswith('# '):p=doc.add_paragraph(style='Title');l=l[2:]
        elif l.startswith('### '):p=doc.add_paragraph(style='Heading 2');l=l[4:]
        elif l.startswith('## '):
            s=l[3:]
            if s.startswith('Проверка доказательной'):p=doc.add_paragraph(style='Subtitle')
            else:p=doc.add_paragraph(style='Heading 1')
            if s=='Источники и проверяемые материалы':source=True
            l=s
        else:p=doc.add_paragraph()
        runs(p,l)
        if source and re.match(r'^\[\d+\]',l):
            p.paragraph_format.line_spacing=1.0;p.paragraph_format.space_after=Pt(3)
            for r in p.runs:r.font.size=Pt(10)
    doc.save(ROOT/(NAME+'.docx'))
    result={'paragraphs':len(doc.paragraphs),'tables':len(doc.tables),'display_equations':eqn,'native_math_objects':len(doc.element.body.xpath('.//m:oMath')),'figures':len(doc.inline_shapes),'source_words':len((ROOT/(NAME+'.md')).read_text().split())}
    assert result['display_equations']==8 and result['native_math_objects']==12 and result['figures']==2
    (ROOT/'document_structure.json').write_text(json.dumps(result,ensure_ascii=False,indent=2))
    print(json.dumps(result))


if __name__=='__main__':build()
