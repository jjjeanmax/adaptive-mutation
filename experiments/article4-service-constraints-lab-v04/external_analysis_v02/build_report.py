"""Build the completed passive external analysis report with editable Word mathematics."""
from __future__ import annotations

import argparse
import subprocess
import csv
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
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
    sec.header.paragraphs[0].text = "Статья 4: внешний анализ, v0.2"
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
    records = list(csv.DictReader((folder.parent / "socrl/results/first_step_by_action.csv").open()))
    rows = [r for r in records if r["behavior"] == "uniform"]
    labels = [("baseline", "Раздельные адреса"), ("ip_rotation", "Смена адреса"), ("shared_ip", "Общий адрес")]
    names = ["MONITOR", "BLOCK_IP", "REDIRECT_HONEYPOT"]
    fig, axes = plt.subplots(1, 3, figsize=(7.5, 3.9), sharey=True)
    for ax, (scenario, title) in zip(axes, labels):
        part = {r["action_name"]: r for r in rows if r["scenario"] == scenario}
        xs = list(range(3))
        c = [100 * float(part[k]["contained_rate"]) for k in names]
        q = [100 * float(part[k]["joint_proxy_rate"]) for k in names]
        ax.bar([x-.17 for x in xs], c, .34, color="#286896", label="Локализация C")
        ax.bar([x+.17 for x in xs], q, .34, color="#4d8c6f", label="Локализация и A=1 (Q)", hatch="//", edgecolor="white", linewidth=.3)
        for x, name in zip(xs,names):
            ax.text(x, 101, "n=" + part[name]["n"], ha="center", va="bottom", fontsize=9.6)
        ax.set_ylim(0,111)
        ax.set_yticks([0,25,50,75,100])
        ax.set_xticks(xs,["Набл.", "Блок.", "Перенапр."],fontsize=9.5)
        ax.set_title(title, fontsize=11, pad=11)
        ax.tick_params(axis="y",labelsize=9.5)
        ax.set_axisbelow(True)
        ax.grid(axis="y", color="#dce1e6", linewidth=.7)
        for side in ["top","right"]:
            ax.spines[side].set_visible(False)
    axes[0].set_ylabel("Доля назначений, %",fontsize=11)
    handles, leglabels = axes[0].get_legend_handles_labels()
    fig.legend(handles,leglabels,loc="lower center",ncol=2,frameon=False,fontsize=10,bbox_to_anchor=(.5,.015))
    fig.tight_layout(rect=(0,.12,1,1))
    for ext in ["png","svg"]:
        fig.savefig(folder/("socrl_first_step."+ext), dpi=220,bbox_inches="tight")
    plt.close(fig)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    src = Path(__file__).resolve().parent
    args.output_dir.mkdir(parents=True, exist_ok=True)
    reference = args.output_dir / "reference_external_analysis.docx"
    make_reference(reference)
    make_figure(src / "figures")
    subprocess.run([sys.executable, str(src / "mole/plot_sensitivity.py")], check=True)
    target = args.output_dir / "article4_external_analysis_v0.2.docx"
    run = subprocess.run([
        "pandoc", str(src / "README.md"), "-f", "markdown", "-t", "docx", "--standalone",
        "--resource-path", str(src), "--reference-doc", str(reference), "-M", "lang=ru-RU",
        "-o", str(target),
    ], check=True, capture_output=True, text=True)
    if "Could not convert TeX math" in run.stderr:
        raise RuntimeError(run.stderr)
    doc = Document(target)
    doc.core_properties.title = "Статья 4: внешний анализ измерений и защитных назначений"
    doc.core_properties.subject = "Выполненный вторичный анализ, v0.2, 14 декабря 2026 года"
    doc.core_properties.author = "Джабиа Нзи Жан Максим"
    doc.core_properties.comments = "Пассивный пересчёт первичных внешних данных; формулы и таблицы редактируются в Word."
    for i, p in enumerate(doc.paragraphs):
        if i == 0:
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.space_after = Pt(8)
            for r in p.runs:
                r.bold = True
                r.font.size = Pt(14)
        if p.style and p.style.name == "Caption":
            p.paragraph_format.first_line_indent = Mm(0)
            p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.LEFT
            for r in p.runs:
                r.font.size = Pt(10.5)
        if p.text.startswith("Таблица "):
            p.paragraph_format.keep_with_next = True
            p.paragraph_format.keep_together = True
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
        widths = {2: [125, 45], 3: [44, 58, 68], 4: [83, 27, 27, 33], 5: [38, 42, 30, 30, 30], 6: [27, 43, 25, 25, 25, 25]}[n]
        if n == 5 and table.rows[0].cells[1].text == "Блокирование":
            widths = [38, 33, 33, 33, 33]
        if n == 5 and table.rows[0].cells[0].text == "Генератор корпуса":
            widths = [39, 38, 24, 45, 24]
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
                    p.paragraph_format.keep_with_next = (
                        ridx == 0 or (len(table.rows) <= 5 and ridx < len(table.rows) - 1)
                    )
                    if ridx > 0 and cidx > 0 and cell.text[:1].isdigit():
                        p.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.RIGHT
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
