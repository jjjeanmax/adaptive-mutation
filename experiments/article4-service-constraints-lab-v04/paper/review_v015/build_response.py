from pathlib import Path
import re

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.opc.constants import RELATIONSHIP_TYPE as RT
from docx.shared import Cm, Pt, RGBColor


ROOT = Path(__file__).resolve().parent
SRC = ROOT / 'response_consensus_article4.md'
OUT = ROOT.parent.parent / 'output/response_consensus_article4.docx'
OUT.parent.mkdir(parents=True, exist_ok=True)
FONT = 'Times New Roman'


def set_fonts(rpr):
    rf = rpr.find(qn('w:rFonts'))
    if rf is None:
        rf = OxmlElement('w:rFonts')
        rpr.insert(0, rf)
    for k in ('asciiTheme', 'hAnsiTheme', 'eastAsiaTheme', 'cstheme', 'csTheme'):
        rf.attrib.pop(qn('w:' + k), None)
    for k in ('ascii', 'hAnsi', 'eastAsia', 'cs'):
        rf.set(qn('w:' + k), FONT)
    lang = rpr.find(qn('w:lang'))
    if lang is None:
        lang = OxmlElement('w:lang')
        rpr.append(lang)
    lang.set(qn('w:val'), 'ru-RU')


def format_run(run, bold=False):
    run.font.name = FONT
    run.font.size = Pt(12)
    run.font.color.rgb = RGBColor(0, 0, 0)
    run.bold = bold
    set_fonts(run._r.get_or_add_rPr())
    return run


def add_link(paragraph, label, url):
    rel_id = paragraph.part.relate_to(url, RT.HYPERLINK, is_external=True)
    hl = OxmlElement('w:hyperlink')
    hl.set(qn('r:id'), rel_id)
    hl.set(qn('w:history'), '1')
    r = OxmlElement('w:r')
    rpr = OxmlElement('w:rPr')
    set_fonts(rpr)
    size = OxmlElement('w:sz')
    size.set(qn('w:val'), '24')
    rpr.append(size)
    color = OxmlElement('w:color')
    color.set(qn('w:val'), '000000')
    rpr.append(color)
    u = OxmlElement('w:u')
    u.set(qn('w:val'), 'single')
    rpr.append(u)
    r.append(rpr)
    t = OxmlElement('w:t')
    t.text = label
    r.append(t)
    hl.append(r)
    paragraph._p.append(hl)


def add_inline(paragraph, text, base_bold=False):
    pattern = r'(\*\*[^*]+\*\*|\[[^\]]+\]\([^\)]+\))'
    for piece in re.split(pattern, text):
        if not piece:
            continue
        if piece.startswith('**') and piece.endswith('**'):
            format_run(paragraph.add_run(piece[2:-2]), bold=True)
        elif piece.startswith('['):
            m = re.fullmatch(r'\[([^\]]+)\]\(([^\)]+)\)', piece)
            if m:
                add_link(paragraph, m.group(1), m.group(2))
            else:
                format_run(paragraph.add_run(piece), bold=base_bold)
        else:
            format_run(paragraph.add_run(piece), bold=base_bold)


doc = Document()
sec = doc.sections[0]
sec.page_width = Cm(21)
sec.page_height = Cm(29.7)
sec.left_margin = Cm(2)
sec.right_margin = Cm(2)
sec.top_margin = Cm(1.8)
sec.bottom_margin = Cm(1.8)
sec.header_distance = Cm(0.7)
sec.footer_distance = Cm(0.9)

for name in ['Normal', 'Body Text', 'Title', 'Subtitle', 'Heading 1', 'Heading 2', 'Footer', 'Header']:
    st = doc.styles[name]
    st.font.name = FONT
    st.font.size = Pt(12)
    st.font.color.rgb = RGBColor(0, 0, 0)
    set_fonts(st.element.get_or_add_rPr())
    pf = st.paragraph_format
    pf.widow_control = True
    pf.line_spacing = 1.08
    pf.space_before = Pt(0)
    pf.space_after = Pt(4)
    pf.first_line_indent = Cm(0.7)
    pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    for border in st.element.xpath('./w:pPr/w:pBdr'):
        border.getparent().remove(border)

for name in ['Heading 1', 'Heading 2']:
    st = doc.styles[name]
    st.font.bold = True
    pf = st.paragraph_format
    pf.first_line_indent = Cm(0)
    pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
    pf.space_before = Pt(10)
    pf.space_after = Pt(5)
    pf.keep_with_next = True
    pf.keep_together = True
    pf.line_spacing = 1.05

st = doc.styles['Title']
st.font.bold = True
st.paragraph_format.first_line_indent = Cm(0)
st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
st.paragraph_format.space_after = Pt(6)
st.paragraph_format.keep_with_next = True

st = doc.styles['Subtitle']
st.paragraph_format.first_line_indent = Cm(0)
st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
st.paragraph_format.space_after = Pt(10)
st.paragraph_format.keep_with_next = True

paragraph_blocks = SRC.read_text(encoding='utf-8').strip().split('\n\n')
for idx, block in enumerate(paragraph_blocks):
    block = block.strip()
    if block.startswith('# '):
        p = doc.add_paragraph(style='Title')
        add_inline(p, block[2:], base_bold=True)
    elif block.startswith('## '):
        p = doc.add_paragraph(style='Heading 1')
        add_inline(p, block[3:], base_bold=True)
    elif idx == 1:
        p = doc.add_paragraph(style='Subtitle')
        add_inline(p, block)
    else:
        p = doc.add_paragraph(style='Body Text')
        add_inline(p, block.replace('\n', ' '))

fp = sec.footer.paragraphs[0]
fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
fp.paragraph_format.first_line_indent = Cm(0)
fp.paragraph_format.space_after = Pt(0)
fp.paragraph_format.line_spacing = 1.0
f = OxmlElement('w:fldSimple')
f.set(qn('w:instr'), 'PAGE')
r = OxmlElement('w:r')
rpr = OxmlElement('w:rPr')
set_fonts(rpr)
sz = OxmlElement('w:sz')
sz.set(qn('w:val'), '24')
rpr.append(sz)
r.append(rpr)
t = OxmlElement('w:t')
t.text = '1'
r.append(t)
f.append(r)
fp._p.append(f)

settings = doc.settings.element
upd = settings.find(qn('w:updateFields'))
if upd is None:
    upd = OxmlElement('w:updateFields')
    settings.append(upd)
upd.set(qn('w:val'), 'true')

props = doc.core_properties
props.title = 'Ответ на рецензию Consensus по статье 4'
props.subject = 'Внутренний рабочий ответ на рецензию редакции v0.14'
props.author = 'Dissertation'
props.keywords = 'статья 4, рецензия, Consensus, границы выводов'
props.comments = ''
OUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUT)
print(OUT)
