from pathlib import Path
import subprocess
import re
from copy import deepcopy
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
from docx import Document
from docx.shared import Mm, Pt, Inches, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

ROOT = Path(__file__).resolve().parent
OUT = ROOT.parent / 'output'
OUT.mkdir(exist_ok=True)
FIG = ROOT / 'figures_v08'
FIG.mkdir(exist_ok=True)

# Figure 4 retains the first series; its independently generated source is unchanged.
import shutil
for extension in ['png', 'svg']:
    prior = ROOT / 'figures_v07' / ('execution_results.' + extension)
    if prior.exists():
        shutil.copyfile(prior, FIG / prior.name)

plt.rcParams.update({'font.family':'Liberation Serif','font.size':12,'svg.fonttype':'none','mathtext.fontset':'stix'})

def box(ax,x,y,w,h,txt,fs=12,fill='#f4f4f4'):
    ax.add_patch(FancyBboxPatch((x-w/2,y-h/2),w,h,boxstyle='round,pad=0.07,rounding_size=0.05',linewidth=.9,edgecolor='#202020',facecolor=fill))
    ax.text(x,y,txt,ha='center',va='center',fontsize=fs,linespacing=1.15)

def arrow(ax,x1,y1,x2,y2,txt=None,dx=0,dy=.1):
    ax.add_patch(FancyArrowPatch((x1,y1),(x2,y2),arrowstyle='-|>',mutation_scale=12,linewidth=.9,color='#222222'))
    if txt: ax.text((x1+x2)/2+dx,(y1+y2)/2+dy,txt,ha='center',va='center',fontsize=10)

def save_fig(fig,name):
    fig.savefig(FIG/(name+'.png'),dpi=300,bbox_inches='tight',pad_inches=.05,facecolor='white')
    fig.savefig(FIG/(name+'.svg'),bbox_inches='tight',pad_inches=.05,facecolor='white')
    plt.close(fig)

fig,ax=plt.subplots(figsize=(7.1,4.4))
ax.set(xlim=(0,12.4),ylim=(0,10.05)); ax.axis('off')
box(ax,3.0,8.65,5.25,1.65,'Сведения об атаке\nГипотезы и необходимые\nконфигурационные сведения',fs=12)
box(ax,9.4,8.65,5.25,1.65,'Состояние обслуживания\nОстаток бюджета, пределы\nи прогнозы последствий',fs=12)
box(ax,6.2,5.65,7.4,1.55,'Алгоритм выбора\nАдрес / привязка / сохранение',fs=13,fill='#ededed')
arrow(ax,3.0,7.75,4.75,6.49)
arrow(ax,9.4,7.75,7.65,6.49)
box(ax,6.2,1.7,4.9,1.65,'Служба документов\nАдрес E и дескриптор S',fs=12)
box(ax,1.3,1.7,2.1,1.35,'Штатные\nклиенты',fs=12)
box(ax,11.1,1.7,2.1,1.35,'Атакующий',fs=12)
arrow(ax,6.2,4.79,6.2,2.59)
ax.text(6.5,3.7,'Команда изменения\nили сохранения',ha='left',va='center',fontsize=11)
arrow(ax,2.44,1.7,3.68,1.7)
arrow(ax,9.96,1.7,8.72,1.7)
ax.text(3.06,2.13,'Запросы',ha='center',fontsize=10)
ax.text(9.34,2.13,'Запросы',ha='center',fontsize=10)
save_fig(fig,'configuration')

fig,ax=plt.subplots(figsize=(7.1,4.35))
ax.set(xlim=(0,12.2),ylim=(0,10.1)); ax.axis('off')
mainx=4.0; w=6.9; holdx=10.4
levels=[9.0,7.15,5.3,3.45,1.6]
texts=['Корректный вход; основание R;\nактуальный прогноз a₀',
       'Есть допустимые активные действия?\nV(a) = 1 и все $U_j(a) \\leq b_j$',
       'Есть допустимое действие\nс положительным G?',
       'Парето-отбор по покрытию G\nи всем компонентам U',
       'Выбор: max G, затем min C,\nзатем установленный порядок r']
for y,txt in zip(levels,texts): box(ax,mainx,y,w,1.05,txt,fs=12)
for y1,y2 in zip(levels[:-1],levels[1:]): arrow(ax,mainx,y1-.58,mainx,y2+.58)
box(ax,holdx,7.15,2.8,2.2,'Сохранить a₀\n\nПричина\nи статус\nпрогноза',fs=11)
for y in levels[:3]:
    start=mainx+w/2+.1
    if y==7.15: arrow(ax,start,y,holdx-1.45,y,'нет',dy=.22)
    else:
        elbow=8.5
        ax.plot([start,elbow,elbow],[y,y,7.15],color='#222',lw=.9)
        ax.text((start+elbow)/2,y+.2,'нет',fontsize=10,ha='center')
        arrow(ax,elbow,7.15,holdx-1.45,7.15)
for y in levels[:3]: ax.text(mainx+.38,y-.93,'да',fontsize=10,ha='left')
save_fig(fig,'algorithm')

fig,ax=plt.subplots(figsize=(7.1,2.4))
labels=['Совпавшее действие','Активное → сохранение','Активное → другое активное']
vals=[1429,141,30]
ax.barh(range(3),vals,color=['#4a4a4a','#969696','#c7c7c7'],height=.58)
ax.set_yticks(range(3),labels,fontsize=11)
ax.invert_yaxis(); ax.set_xlim(0,1600)
ax.set_xticks([0,400,800,1200,1600]); ax.tick_params(axis='x',labelsize=10)
ax.set_xlabel('Число задач (всего 1 600)',fontsize=11)
for y,v in enumerate(vals): ax.text(v+20,y,f'{v:,}'.replace(',',' '),va='center',fontsize=11)
ax.spines[['top','right','left']].set_visible(False); ax.tick_params(axis='y',length=0)
ax.grid(axis='x',alpha=.15); ax.set_axisbelow(True)
fig.tight_layout()
save_fig(fig,'paired_results')

def set_style(doc,name,size=12,bold=False,align=WD_ALIGN_PARAGRAPH.JUSTIFY,indent=7,space_before=0,space_after=4,line=1.08):
    st=doc.styles[name] if name in doc.styles else doc.styles.add_style(name,WD_STYLE_TYPE.PARAGRAPH)
    st.font.name='Times New Roman'; st.font.size=Pt(size); st.font.bold=bold; st.font.color.rgb=RGBColor(0,0,0)
    st.paragraph_format.alignment=align
    st.paragraph_format.first_line_indent=Mm(indent)
    st.paragraph_format.space_before=Pt(space_before)
    st.paragraph_format.space_after=Pt(space_after)
    st.paragraph_format.line_spacing=line
    st.paragraph_format.widow_control=True
    rpr=st.element.get_or_add_rPr()
    fonts=rpr.find(qn('w:rFonts'))
    if fonts is None: fonts=OxmlElement('w:rFonts'); rpr.append(fonts)
    for k in list(fonts.attrib):
        if 'theme' in k.lower(): del fonts.attrib[k]
    for k in ['ascii','hAnsi','eastAsia','cs']: fonts.set(qn('w:'+k),'Times New Roman')
    lang=rpr.find(qn('w:lang'))
    if lang is None: lang=OxmlElement('w:lang');rpr.append(lang)
    lang.set(qn('w:val'),'ru-RU')
    return st

ref=Document()
s=ref.sections[0]
s.page_width=Mm(210);s.page_height=Mm(297)
s.top_margin=Mm(18);s.bottom_margin=Mm(18);s.left_margin=Mm(20);s.right_margin=Mm(20)
s.header_distance=Mm(7);s.footer_distance=Mm(9)
for name in ['Normal','Body Text','First Paragraph']: set_style(ref,name)
set_style(ref,'Article Title',13,True,WD_ALIGN_PARAGRAPH.CENTER,0,4,8,1.05)
set_style(ref,'Article Author',11,False,WD_ALIGN_PARAGRAPH.CENTER,0,0,3,1)
set_style(ref,'English Title',11,True,WD_ALIGN_PARAGRAPH.CENTER,0,6,6,1.05)
set_style(ref,'Table Caption',10,False,WD_ALIGN_PARAGRAPH.CENTER,0,6,4,1)
set_style(ref,'Caption',10,False,WD_ALIGN_PARAGRAPH.CENTER,0,4,6,1)
for name in ['Heading 1','Heading 2']:
    hs=set_style(ref,name,12,True,WD_ALIGN_PARAGRAPH.LEFT,0,10,5,1.05)
    hs.paragraph_format.keep_with_next=True
    hs.paragraph_format.keep_together=True
set_style(ref,'Bibliography',10.5,False,WD_ALIGN_PARAGRAPH.LEFT,0,0,5,1)
set_style(ref,'Footnote Text',10,False,WD_ALIGN_PARAGRAPH.LEFT,0,0,0,1)
set_style(ref,'Table Body',10.5,False,WD_ALIGN_PARAGRAPH.LEFT,0,0,0,1)
set_style(ref,'Footer',10,False,WD_ALIGN_PARAGRAPH.CENTER,0,0,0,1)
if 'Hyperlink' in ref.styles:
    ref.styles['Hyperlink'].font.color.rgb=RGBColor(0,0,0)
    ref.styles['Hyperlink'].font.underline=False

settings=ref.settings.element
mathpr=settings.find(qn('m:mathPr'))
if mathpr is None: mathpr=OxmlElement('m:mathPr'); settings.append(mathpr)
mf=OxmlElement('m:mathFont');mf.set(qn('m:val'),'Cambria Math');mathpr.append(mf)
auto=OxmlElement('w:autoHyphenation');auto.set(qn('w:val'),'false');settings.append(auto)
ref.save(ROOT/'reference_v08.docx')

converted=subprocess.run(['pandoc',str(ROOT/'article4_v0.8.md'),'-f','markdown','-t','docx','--standalone','--resource-path',str(ROOT),'--reference-doc',str(ROOT/'reference_v08.docx'),'-M','lang=ru-RU','-o',str(OUT/'article4_v0.8.docx')],check=True,cwd=ROOT,capture_output=True,text=True)
if 'Could not convert TeX math' in converted.stderr:raise RuntimeError(converted.stderr)
doc=Document(OUT/'article4_v0.8.docx')
doc.core_properties.title='Многокритериальный выбор защитной мутации инфраструктуры при ограничениях на качество обслуживания'
doc.core_properties.author='Джабиа Нзи Жан Максим'
doc.core_properties.subject='Статья 4. Редакция 0.8. 13.12.2026'
doc.core_properties.keywords='MTD; SLA; бюджет ошибок; многокритериальный выбор'
doc.core_properties.comments='Сохранена структура v0.7; добавлена вторая серия: 72 калибровочных и 144 проверочных эпизода при израсходованном бюджете и нагрузках 160/240 операций в секунду; формулы и таблицы редактируются в Word.'
for rf in doc.styles.element.xpath('.//w:rFonts'):
    for k in list(rf.attrib):
        if 'theme' in k.lower():del rf.attrib[k]
for name in ['Heading 1','Heading 2']:
    doc.styles[name].font.name='Times New Roman'
    doc.styles[name].font.size=Pt(12)
mathpr=doc.settings.element.find(qn('m:mathPr'))
if mathpr is None:mathpr=OxmlElement('m:mathPr');doc.settings.element.append(mathpr)
mf=OxmlElement('m:mathFont');mf.set(qn('m:val'),'Cambria Math');mathpr.append(mf)
for grow in doc.element.xpath('.//m:grow'):
    grow.set(qn('m:val'),'0')
def math_literal(value):
    r=OxmlElement('m:r')
    pr=OxmlElement('m:rPr');sty=OxmlElement('m:sty');sty.set(qn('m:val'),'p');pr.append(sty);r.append(pr)
    txt=OxmlElement('m:t');txt.text=value;r.append(txt)
    return r
# Keep ordinary delimiters at text size; no displayed expression needs a tall delimiter.
for delim in reversed(doc.element.xpath('.//m:d')):
    pr=delim.find(qn('m:dPr'))
    first=pr.find(qn('m:begChr')) if pr is not None else None
    last=pr.find(qn('m:endChr')) if pr is not None else None
    beg=first.get(qn('m:val'),'(') if first is not None else '('
    end=last.get(qn('m:val'),')') if last is not None else ')'
    # Equation numbers are removed later from their final delimiter node.
    if delim.getparent().tag==qn('m:oMath') and delim is delim.getparent()[-1] and ''.join(delim.itertext()).isdigit():continue
    parent=delim.getparent();idx=parent.index(delim);new=[]
    if beg:new.append(math_literal(beg))
    for expr in delim.findall(qn('m:e')):
        new.extend(list(expr))
    if end:new.append(math_literal(end))
    parent.remove(delim)
    for node in new:parent.insert(idx,node);idx+=1
for r in doc.element.xpath('.//m:r'):
    sty=r.find(qn('m:rPr'))
    isplain=sty is not None and sty.find(qn('m:sty')) is not None and sty.find(qn('m:sty')).get(qn('m:val'))=='p'
    if isplain:
        rp=r.find(qn('w:rPr'))
        if rp is None:
            rp=OxmlElement('w:rPr');r.insert(1 if r.find(qn('m:rPr')) is not None else 0,rp)
        it=OxmlElement('w:i');it.set(qn('w:val'),'0');rp.append(it)
# Force named operators to upright ordinary text for LibreOffice's OMML importer.
for r in doc.element.xpath('.//m:r'):
    t=r.find(qn('m:t'))
    if t is None or t.text not in {'min','max','argmin'}:continue
    pr=r.find(qn('m:rPr'))
    if pr is None:pr=OxmlElement('m:rPr');r.insert(0,pr)
    normal=OxmlElement('m:nor');normal.set(qn('m:val'),'1');pr.append(normal)
    rp=r.find(qn('w:rPr'))
    if rp is None:rp=OxmlElement('w:rPr');r.insert(1,rp)
    fonts=OxmlElement('w:rFonts')
    for key in ['ascii','hAnsi','eastAsia','cs']:fonts.set(qn('w:'+key),'Times New Roman')
    rp.append(fonts)
    italic=OxmlElement('w:i');italic.set(qn('w:val'),'0');rp.append(italic)
for s in doc.sections:
    p=s.footer.paragraphs[0]
    p.style=doc.styles['Footer'];p.alignment=WD_ALIGN_PARAGRAPH.CENTER
    field=OxmlElement('w:fldSimple');field.set(qn('w:instr'),'PAGE');p._p.append(field)

for i,p in enumerate(doc.paragraphs):
    if p.style.name.startswith('Heading'):
        for r in p.runs:
            r.font.name='Times New Roman';r.font.size=Pt(12);r.font.bold=True
    if p.text == 'Библиографический список':
        p.paragraph_format.page_break_before=True
    if p.text.startswith('УДК'):
        p.alignment=WD_ALIGN_PARAGRAPH.LEFT;p.paragraph_format.first_line_indent=Mm(0)
    if p.text.startswith('Рисунок'):
        p.style=doc.styles['Caption'];p.paragraph_format.keep_together=True
    if p.text.startswith('Алгоритм 1') or p.text.startswith('Вход:') or p.text.startswith('Выход:'):
        p.paragraph_format.first_line_indent=Mm(0);p.paragraph_format.keep_with_next=True
    if p.text.startswith('Таблица'):
        p.style=doc.styles['Table Caption'];p.paragraph_format.keep_with_next=True;p.paragraph_format.keep_together=True
    if re.match(r'^\[[0-9]+\]',p.text):
        p.style=doc.styles['Bibliography'];p.paragraph_format.keep_together=True
    if p._p.xpath('.//w:drawing'):
        p.alignment=WD_ALIGN_PARAGRAPH.CENTER;p.paragraph_format.first_line_indent=Mm(0)
        p.paragraph_format.keep_with_next=True;p.paragraph_format.keep_together=True
        p.paragraph_format.space_before=Pt(8);p.paragraph_format.space_after=Pt(3)
    if p._p.xpath('./m:oMathPara'):
        p.alignment=WD_ALIGN_PARAGRAPH.CENTER;p.paragraph_format.first_line_indent=Mm(0)
        p.paragraph_format.keep_together=True;p.paragraph_format.space_before=Pt(5);p.paragraph_format.space_after=Pt(6)
    if p.text.startswith('Аннотация.') or p.text.startswith('Abstract.'):
        p.paragraph_format.line_spacing=1;p.paragraph_format.space_after=Pt(4)
        for r in p.runs:r.font.size=Pt(11)
    if p.text.startswith('Ключевые слова:') or p.text.startswith('Keywords:'):
        p.paragraph_format.line_spacing=1;p.paragraph_format.space_after=Pt(5)
        for r in p.runs:r.font.size=Pt(10)

widths=[
    [30,67,73],
    [24,73,73],
    [25,126,19],
    [15,155],
    [36,19,25,32,28,30],
    [57,38,33,21,21],
    [77,31,31,31],
    [62,108],
    [89,40.5,40.5],
    [50,30,30,30,30],
    [75,30,30,35],
    [90,40,40],
    [98,27,27,18],
    [68,34,34,34],
    [63,29,25,25,28],
    [28,22,25,29,31,35],
    [80,30,30,30],
    [69,31,35,35],
]
assert len(doc.tables)==len(widths),(len(doc.tables),len(widths))
for table_index, (table, ws) in enumerate(zip(doc.tables,widths)):
    hold_table = table_index in {1, 3, 8, 9, 13, 14, 15, 16, 17}
    table.alignment=WD_TABLE_ALIGNMENT.CENTER;table.autofit=False
    tblpr=table._tbl.tblPr
    old=tblpr.find(qn('w:tblW'))
    if old is not None: old.set(qn('w:type'),'dxa');old.set(qn('w:w'),str(round(170/25.4*1440)))
    grid=table._tbl.tblGrid
    for c,w in zip(grid.gridCol_lst,ws):c.set(qn('w:w'),str(round(w/25.4*1440)))
    borders=OxmlElement('w:tblBorders')
    for e in ['top','left','bottom','right','insideH','insideV']:
        el=OxmlElement('w:'+e);el.set(qn('w:val'),'single');el.set(qn('w:sz'),'4');el.set(qn('w:color'),'B7B7B7');borders.append(el)
    tblpr.append(borders)
    margins=OxmlElement('w:tblCellMar')
    for side,val in [('top',65),('left',85),('bottom',65),('right',85)]:
        el=OxmlElement('w:'+side);el.set(qn('w:w'),str(val));el.set(qn('w:type'),'dxa');margins.append(el)
    tblpr.append(margins)
    for ri,row in enumerate(table.rows):
        trpr=row._tr.get_or_add_trPr()
        nosplit=OxmlElement('w:cantSplit');trpr.append(nosplit)
        if ri==0:
            rep=OxmlElement('w:tblHeader');rep.set(qn('w:val'),'true');trpr.append(rep)
        for ci,cell in enumerate(row.cells):
            cell.width=Mm(ws[ci]);cell.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
            if ri==0:
                shd=OxmlElement('w:shd');shd.set(qn('w:fill'),'F2F2F2');cell._tc.get_or_add_tcPr().append(shd)
            for p in cell.paragraphs:
                p.style=doc.styles['Table Body'];p.paragraph_format.keep_with_next=(hold_table and ri < len(table.rows)-1)
                p.alignment=WD_ALIGN_PARAGRAPH.LEFT if ci==0 or len(ws)<4 else WD_ALIGN_PARAGRAPH.CENTER
                if ri==0:
                    for r in p.runs:r.font.bold=True
                for r in p.runs:r.font.size=Pt(10.5)
            if ri==0:
                for node in cell._tc.xpath('.//m:r'):
                    rp=node.find(qn('w:rPr'))
                    if rp is None:rp=OxmlElement('w:rPr');node.insert(0,rp)
                    b=OxmlElement('w:b');rp.append(b)
equations=0
for p in list(doc.paragraphs):
    exprs=p._p.xpath('./m:oMathPara/m:oMath')
    if not exprs:continue
    expr=exprs[0]
    last=expr[-1]
    number=''.join(last.itertext())
    if last.tag!=qn('m:d') or not number.isdigit():continue
    expr.remove(last)
    while len(expr) and expr[-1].tag==qn('m:r') and not ''.join(expr[-1].itertext()).strip():expr.remove(expr[-1])
    table=doc.add_table(rows=1,cols=2)
    table.alignment=WD_TABLE_ALIGNMENT.CENTER;table.autofit=False
    for cell,wid in zip(table.rows[0].cells,[155,15]):
        cell.width=Mm(wid);cell.vertical_alignment=WD_CELL_VERTICAL_ALIGNMENT.CENTER
    for col,wid in zip(table._tbl.tblGrid.gridCol_lst,[155,15]):col.set(qn('w:w'),str(round(wid/25.4*1440)))
    b=OxmlElement('w:tblBorders')
    for edge in ['top','left','bottom','right','insideH','insideV']:
        e=OxmlElement('w:'+edge);e.set(qn('w:val'),'nil');b.append(e)
    table._tbl.tblPr.append(b)
    nosplit=OxmlElement('w:cantSplit');table.rows[0]._tr.get_or_add_trPr().append(nosplit)
    p._p.addprevious(table._tbl)
    c0=table.cell(0,0)
    c0._tc.remove(c0.paragraphs[0]._p)
    c0._tc.append(p._p)
    p.paragraph_format.keep_with_next=False
    nump=table.cell(0,1).paragraphs[0]
    nump.style=doc.styles['Normal'];nump.paragraph_format.first_line_indent=Mm(0)
    nump.alignment=WD_ALIGN_PARAGRAPH.RIGHT;nump.add_run('('+number+')')
    equations+=1
assert equations==9,equations
# Keep task/result numbering visible in both Word and LibreOffice.
list_number = 0
for p in doc.paragraphs:
    ppr = p._p.find(qn('w:pPr'))
    numpr = ppr.find(qn('w:numPr')) if ppr is not None else None
    if numpr is None:
        list_number = 0
        continue
    list_number += 1
    ppr.remove(numpr)
    p.paragraph_format.left_indent=Mm(0)
    p.paragraph_format.first_line_indent=Mm(0)
    p.paragraph_format.tab_stops.clear_all()
    p.paragraph_format.tab_stops.add_tab_stop(Mm(7))
    run=p.add_run(str(list_number)+"\t")
    run.text=str(list_number)+".\t"
    p._p.remove(run._r)
    p._p.insert(1,run._r)

doc.save(OUT/'article4_v0.8.docx')
print('Created',OUT/'article4_v0.8.docx')
print('Content tables:',len(widths),'equation layouts:',equations,'inline images:',len(doc.inline_shapes),'paragraphs:',len(doc.paragraphs))
