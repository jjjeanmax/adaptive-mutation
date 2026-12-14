"""Build the reviewable validation program; no external service/testbed execution."""
from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from docx import Document
from docx.enum.style import WD_STYLE_TYPE
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Mm, Pt, RGBColor


def fonts(rpr):
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.insert(0, rf)
    for key in list(rf.attrib):
        if "theme" in key.lower():
            del rf.attrib[key]
    for key in ("ascii", "hAnsi", "eastAsia", "cs"):
        rf.set(qn("w:" + key), "Times New Roman")
    lang = OxmlElement("w:lang")
    lang.set(qn("w:val"), "ru-RU")
    rpr.append(lang)


def make_reference(path):
    doc = Document()
    for name in ("First Paragraph", "Compact", "Table Body"):
        if name not in doc.styles:
            doc.styles.add_style(name, WD_STYLE_TYPE.PARAGRAPH)
    sec = doc.sections[0]
    sec.page_width, sec.page_height = Mm(210), Mm(297)
    sec.left_margin = sec.right_margin = Mm(20)
    sec.top_margin = sec.bottom_margin = Mm(18)
    sec.header_distance, sec.footer_distance = Mm(7), Mm(9)
    for st in doc.styles:
        if st.type == 1:
            st.font.name = "Times New Roman"
            st.font.size = Pt(12)
            st.font.color.rgb = RGBColor(0, 0, 0)
            fonts(st.element.get_or_add_rPr())
            pf = st.paragraph_format
            pf.line_spacing = 1.08
            pf.space_after = Pt(4)
            pf.widow_control = True
    for name in ("Normal", "Body Text", "First Paragraph"):
        if name in doc.styles:
            pf = doc.styles[name].paragraph_format
            pf.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
            pf.first_line_indent = Mm(7)
    for name in ("Heading 1", "Heading 2", "Heading 3"):
        st = doc.styles[name]
        st.font.bold = True
        pf = st.paragraph_format
        pf.alignment = WD_ALIGN_PARAGRAPH.LEFT
        pf.first_line_indent = Mm(0)
        pf.space_before, pf.space_after = Pt(9), Pt(4)
        pf.keep_with_next = pf.keep_together = True
    for name in ("Header", "Footer", "Caption"):
        st = doc.styles[name]
        st.font.size = Pt(10)
        st.paragraph_format.first_line_indent = Mm(0)
        st.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sec.header.paragraphs[0].text = "Статья 4 · Внешние данные и прикладная валидация · v0.1"
    footer = sec.footer.paragraphs[0]
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    footer._p.append(fld)
    math = OxmlElement("m:mathPr")
    mf = OxmlElement("m:mathFont")
    mf.set(qn("m:val"), "Cambria Math")
    math.append(mf)
    doc.settings.element.append(math)
    doc.save(path)


def make_figure(folder):
    folder.mkdir(exist_ok=True)
    fig, ax = plt.subplots(figsize=(10.2, 4.1))
    ax.set_xlim(0, 10.2)
    ax.set_ylim(0, 4.1)
    ax.axis("off")
    boxes = {
        "observations": (0.25, 2.7, 2.75, 0.9, "События, доступные\nдо решения"),
        "controller": (3.65, 2.7, 2.8, 0.9, "Оцениватель\nи контроллер"),
        "action": (7.1, 2.7, 2.85, 0.9, "Применённое\nзащитное действие"),
        "users": (0.25, 0.5, 2.75, 0.9, "Штатные\nпользователи"),
        "system": (3.65, 0.5, 2.8, 0.9, "Проверяемая\nсистема"),
        "observer": (7.1, 0.5, 2.85, 0.9, "Независимый измеритель\nисхода и обслуживания"),
    }
    for key, (x, y, w, h, label) in boxes.items():
        fill = "#EDF3F7" if key != "observer" else "#EDF3EB"
        ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.05,rounding_size=0.08",
                                   facecolor=fill, edgecolor="#263645", linewidth=1.2))
        ax.text(x + w / 2, y + h / 2, label, ha="center", va="center", fontsize=12,
                fontfamily="DejaVu Sans", color="#172530")
    def arrow(a, b, rad=0):
        ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=13,
                                    linewidth=1.3, color="#263645",
                                    connectionstyle=f"arc3,rad={rad}"))
    arrow((3.05, 3.15), (3.58, 3.15))
    arrow((6.5, 3.15), (7.03, 3.15))
    arrow((8.5, 2.64), (6.2, 1.48))
    arrow((3.05, 0.95), (3.58, 0.95))
    arrow((6.5, 0.95), (7.03, 0.95))
    arrow((3.9, 1.48), (1.7, 2.63), rad=-0.08)
    ax.text(5.1, 3.94, "Известный исход не подаётся на вход решения", ha="center", fontsize=11,
            fontfamily="DejaVu Sans", color="#172530")
    fig.tight_layout(pad=0.2)
    for ext in ("png", "svg"):
        fig.savefig(folder / f"independent_outcome.{ext}", dpi=180, bbox_inches="tight")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    src = Path(__file__).resolve().parent
    args.output_dir.mkdir(parents=True, exist_ok=True)
    reference = args.output_dir / "reference_validation.docx"
    make_reference(reference)
    make_figure(src / "figures")
    target = args.output_dir / "article4_validation_program_v0.1.docx"
    run = subprocess.run([
        "pandoc", str(src / "README.md"), "-f", "markdown", "-t", "docx", "--standalone",
        "--resource-path", str(src), "--reference-doc", str(reference), "-M", "lang=ru-RU",
        "-o", str(target),
    ], check=True, capture_output=True, text=True)
    if "Could not convert TeX math" in run.stderr:
        raise RuntimeError(run.stderr)
    doc = Document(target)
    doc.core_properties.title = "Статья 4: проверка по внешним данным и программа прикладной валидации"
    doc.core_properties.subject = "Проект программы, v0.1, 14 декабря 2026 года"
    doc.core_properties.author = "Джабиа Нзи Жан Максим"
    doc.core_properties.comments = "Новые испытания не заявлены; формулы и таблицы редактируются в Word."
    for i, p in enumerate(doc.paragraphs):
        if i == 0:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(8)
            for r in p.runs:
                r.bold = True
                r.font.size = Pt(14)
        if p._p.xpath(".//m:oMathPara"):
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.first_line_indent = Mm(0)
            p.paragraph_format.keep_together = True
        if p.text.startswith("[") and p.text[1:2].isdigit() or p.text.startswith("[П"):
            p.paragraph_format.first_line_indent = Mm(0)
            p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            for r in p.runs:
                r.font.size = Pt(10.5)
    for table in doc.tables:
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        table.autofit = False
        table.style = "Table Grid"
        tblpr = table._tbl.tblPr
        tblw = tblpr.find(qn("w:tblW"))
        tblw.set(qn("w:type"), "dxa")
        tblw.set(qn("w:w"), str(round(170 / 25.4 * 1440)))
        borders = OxmlElement("w:tblBorders")
        for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
            edge = OxmlElement("w:" + side)
            edge.set(qn("w:val"), "single")
            edge.set(qn("w:sz"), "4")
            edge.set(qn("w:color"), "B7B7B7")
            borders.append(edge)
        tblpr.append(borders)
        margins = OxmlElement("w:tblCellMar")
        for side, value in (("top", 65), ("left", 85), ("bottom", 65), ("right", 85)):
            edge = OxmlElement("w:" + side)
            edge.set(qn("w:w"), str(value))
            edge.set(qn("w:type"), "dxa")
            margins.append(edge)
        tblpr.append(margins)
        n = len(table.columns)
        widths = {2: [125, 45], 3: [46, 58, 66]}[n]
        for col, width in zip(table.columns, widths):
            col.width = Mm(width)
        for ridx, row in enumerate(table.rows):
            trpr = row._tr.get_or_add_trPr()
            no_split = OxmlElement("w:cantSplit")
            trpr.append(no_split)
            if ridx == 0:
                for existing in trpr.findall(qn("w:tblHeader")):
                    trpr.remove(existing)
                repeat = OxmlElement("w:tblHeader")
                repeat.set(qn("w:val"), "true")
                trpr.append(repeat)
            for cidx, cell in enumerate(row.cells):
                cell.width = Mm(widths[cidx])
                cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
                for p in cell.paragraphs:
                    p.style = doc.styles["Table Body"]
                    p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
                    p.paragraph_format.first_line_indent = Mm(0)
                    p.paragraph_format.line_spacing = 1.0
                    p.paragraph_format.space_after = Pt(3)
                    p.paragraph_format.space_before = Pt(3)
                    p.paragraph_format.keep_with_next = False
                    for r in p.runs:
                        fonts(r._r.get_or_add_rPr())
                        r.font.size = Pt(10.5)
                        if ridx == 0:
                            r.bold = True
                if ridx == 0:
                    shd = OxmlElement("w:shd")
                    shd.set(qn("w:fill"), "E8EDF2")
                    cell._tc.get_or_add_tcPr().append(shd)
    doc.save(target)
    print(target)


if __name__ == "__main__":
    main()
