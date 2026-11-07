# -*- coding: utf-8 -*-
"""Build article3_v0.5.1.docx from article3_v0.5.docx: the description of Prule matches the code.

Usage: python build_article3_v0.5.1.py article3_v0.5.docx OUT.docx [OUT_changes.md]

The direct rule (same_input_rule) reads every successful direct work request before the cutoff whose
resource depends only on e and/or s and whose versions equal the current configuration, and collects the
SET of dependency patterns seen: only {e} -> aE, only {s} -> aS, both {e} and {s} separately -> fallback,
a resource with both dependencies -> tie resolved by the common random rule, nothing -> fallback. It is
not "the last use". Three places said "последнее использование": the policy notation paragraph (4.2),
the Prule row of table 5 and the discussion of C2 in 5.6.
"""
import pathlib
import re
import sys
import zipfile

sys.stdout.reconfigure(encoding="utf-8")
SRC, OUT = sys.argv[1], sys.argv[2]
MD = sys.argv[3] if len(sys.argv) > 3 else None

z = zipfile.ZipFile(SRC)
doc = z.read("word/document.xml").decode("utf-8")
b0, b1 = doc.index("<w:body>") + 8, doc.rindex("</w:body>")
body = doc[b0:b1]
items = re.findall(r"<w:p[ >].*?</w:p>|<w:p/>|<w:tbl>.*?</w:tbl>|<w:sectPr.*?</w:sectPr>", body, flags=re.S)
assert "".join(items) == body


def text(x):
    return "".join(re.findall(r"<w:t(?: [^>]*)?>([^<]*)</w:t>", x))


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def find(needle):
    hits = [i for i, it in enumerate(items) if needle in text(it)]
    assert len(hits) == 1, (needle[:50], hits)
    return hits[0]


LOG = []


def edit(needle_old, new):
    i = find(needle_old)
    raw = items[i]
    assert raw.count(esc(needle_old)) == 1, (i, "split runs")
    items[i] = raw.replace(esc(needle_old), esc(new), 1)
    LOG.append((needle_old, new))


def cell_sub(old, new):
    hits = 0
    for i, it in enumerate(items):
        if not it.startswith("<w:tbl>"):
            continue
        for c in re.findall(r"<w:tc>.*?</w:tc>", it, flags=re.S):
            if text(c) == old:
                n = [0]

                def sub(m):
                    n[0] += 1
                    return m.group(1) + (esc(new) if n[0] == 1 else "") + m.group(2)
                nc = re.sub(r"(<w:t(?: [^>]*)?>)[^<]*(</w:t>)", sub, c)
                assert text(nc) == new
                items[i] = items[i].replace(c, nc, 1)
                hits += 1
    assert hits == 1, (old[:40], hits)
    LOG.append((old, new))


OLD_NOTATION = ("Prule — прямое правило по последнему наблюдаемому использованию соответствия;")
NEW_NOTATION = ("Prule — прямое правило по наблюдаемым использованиям: оно учитывает множество зависимостей всех успешных рабочих "
                "обращений с текущими версиями соответствий и изменяет единственную наблюдаемую зависимость, а при обеих по "
                "отдельности применяет общий резерв;")
OLD_CELL = ("Прямое правило по последнему наблюдаемому использованию соответствия: изменяется зависимость, использованная "
            "последней; свидетельства службы обнаружения не читаются")
NEW_CELL = ("Прямое правило по наблюдаемым использованиям: множество зависимостей всех успешных рабочих обращений с текущими "
            "версиями; одна наблюдаемая зависимость — изменяется она, обе по отдельности — общий резерв, ресурс с двумя "
            "зависимостями — общее правило ничьей; свидетельства службы обнаружения не читаются")
OLD_C2 = "Prule выбрал aS по последнему использованию."
NEW_C2 = "Prule выбрал aS, поскольку среди успешных обращений с текущими версиями наблюдалась только зависимость R1 от привязки."

edit(OLD_NOTATION, NEW_NOTATION)
cell_sub(OLD_CELL, NEW_CELL)
edit(OLD_C2, NEW_C2)
newdoc = doc[:b0] + "".join(items) + doc[b1:]
assert "последнему использованию" not in "".join(text(x) for x in items) and "последнему наблюдаемому" not in "".join(text(x) for x in items)
import xml.dom.minidom  # noqa: E402
xml.dom.minidom.parseString(newdoc.encode("utf-8"))
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zo:
    for info in z.infolist():
        zo.writestr(info, newdoc.encode("utf-8") if info.filename == "word/document.xml" else z.read(info.filename))
print("docx:", OUT, "| edits", len(LOG))
if MD:
    parts = ["# Статья 3, редакция v0.5.1: описание Prule согласовано с кодом\n\n"
             "Основа: article3_v0.5.docx. По отзыву на v0.5: прямое правило в коде учитывает множество зависимостей всех успешных "
             "рабочих обращений с текущими версиями (одна зависимость — изменяется она; обе по отдельности — общий резерв; ресурс с "
             "двумя зависимостями — общее правило ничьей), а не последнее использование. Три места исправлены; числа не менялись.\n\n---\n\n"]
    for old, new in LOG:
        parts.append(f"Было: «{old}»\n\nСтало: «{new}»\n\n---\n\n")
    pathlib.Path(MD).write_text("".join(parts), encoding="utf-8", newline="\n")
    print("markdown:", MD)
