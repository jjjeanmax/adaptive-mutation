# -*- coding: utf-8 -*-
"""Build article3_v0.4.3.docx from article3_v0.4.2.docx and emit article3_v0.4.3_changes.md.

Usage: python build_article3_v0.4.3.py article3_v0.4.2.docx figure.png OUT.docx [OUT_changes.md]

v0.4.3 = v0.4.2 plus the decisions of 8 November 2026 (third review round and the author's decision):
PI_phase stays the main variant and the main confirmatory comparison; PI_set is a short formal extension
of the method for an ambiguous state (3.3), with PI_set_reserve as a separate control and the oracle arms
rho / rho_0 in 4.2; the time-ordered definition of "used" (2.2); the success-gated agent protocol (4.3, 5.6);
the registered series plan with its numbers (4.4, 4.5: exact sign test, threshold 43, limit 40 blocks, the
confirmatory conclusion for the main contrast at the exact oracle only, PI_set joint indicators); figure 1
(testbed v2 and the selection loop) in 5.6; the conclusion and reference [8].
Edits are made in word/document.xml of v0.4.2 by text anchors; styles, OMML and tables are preserved.
"""
import pathlib
import re
import struct
import sys
import zipfile

sys.stdout.reconfigure(encoding="utf-8")
SRC, PNG, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
MD = sys.argv[4] if len(sys.argv) > 4 else None

# ----------------------------------------------------------------------------- texts
S22_ANCHOR = "Приобретённое, но ещё не использованное соответствие поддерживает гипотезу"
S22_ADD = ("Соответствие считается использованным, только если наблюдаемое использование того же соответствия получено не "
           "раньше его последнего приобретения; более раннее использование не поглощает новое приобретение, и такое "
           "приобретение остаётся неиспользованным. ")

S33_ANCHOR = "Для основной проверки типа воздействия отказ разрешается общим резервным правилом выбора по состоянию."
BLOCK_33 = [
    ("P", "Расширение для множества допустимых фаз (PI_set). Основной вариант PI_phase рассчитан на одну допустимую фазу в Qₜ. "
          "Когда контракт состояния передаёт несколько фаз, выбор выполняется по правилам, зафиксированным до серии и "
          "совпадающим с правилами стыка оценивателя и контроллера: (1) активные множества по всем допустимым фазам "
          "объединяются, как в 3.1, и правило (4) применяется к Hₜᵃᶜᵗ; (2) если q₀ входит в Qₜ, метод возвращает сохранение "
          "конфигурации a0 с основанием «возможна штатная работа» — вето действует по включению и раньше любого предпочтения, "
          "ничьей или резерва; (3) допустимая информационная ничья — несколько действий с одинаковыми непустыми наибольшими "
          "множествами Dₜ — разрешается заранее зафиксированным симметричным правилом и записывается как основание без "
          "уникального предпочтения; (4) при отсутствии информационного основания — пустом Hₜᵃᶜᵗ, несопоставимых множествах "
          "или отсутствии положительного эффекта — PI_set возвращает a0 с причиной отказа даже тогда, когда таблица состояния "
          "единогласна по всем допустимым фазам. При одной допустимой фазе поведение PI_set совпадает с PI_phase, включая "
          "резерв. Единогласный резерв по состоянию при нескольких фазах проверяется отдельным контролем PI_set_reserve, "
          "чтобы эффект резерва не смешивался с эффектом правила."),
    ("P", "Запись решения PI_set хранит раздельно наличие информационного основания, уникальность предпочтения, действие "
          "информационного правила до вето, срабатывание вето q₀ и ветвь резерва; a0 всегда сопровождается причиной "
          "(возможная штатная работа, отсутствие обоснованного выбора при нескольких фазах, отклонение записи состояния), "
          "потому что эти исходы различаются по смыслу и учитываются отдельно."),
]

T5_NEW_ROWS = [
    ["PI_set", "Как PI_phase при одной фазе; при нескольких фазах — объединение Hₜᵃᶜᵗ, вето q₀, допустимая ничья, a0 без "
               "информационного основания (3.3)", "Формальное расширение для неоднозначного состояния"],
    ["PI_set_reserve", "PI_set с единогласным резервом Pstate при нескольких фазах", "Контроль эффекта резерва отдельно от правила"],
]
S42_RESERVE_ANCHOR = "применение резерва учитывается отдельно."
S42_RESERVE_ADD = " PI_set при нескольких допустимых фазах резерв не использует (3.3)."
S42_ORACLE_ANCHOR = "а реальный оцениватель подключается в интеграционной проверке."
S42_ORACLE_ADD = (" Поведение расширения PI_set проверяется в отдельных плечах оракула: с вероятностью ρ к истинной фазе "
                  "добавляется соседняя по таблице смешения (множество из двух фаз, содержащее истинную), с вероятностью ρ₀ к "
                  "множеству добавляется q₀; розыгрыши ε, ρ и ρ₀ независимы, выполняются по семьям и регистрируются. "
                  "Подтверждающее сравнение остаётся сравнением PI_phase с Prule при точном оракуле; плечи ε, ρ и ρ₀ — "
                  "вторичные сравнения и анализ чувствительности.")

S43_ANCHOR = "они не вводятся для принудительного успеха предлагаемой политики."
BLOCK_43 = [
    ("P", "Поведение тестируемого клиента в основной серии задаётся числом успешных операций, а не расписанием: переход от "
          "сбора на R1 к обнаружению R2 происходит после k успешных содержательных операций на R1; отказы и повторные "
          "обнаружения в этот счёт не входят, поэтому мутация во время сбора удлиняет сбор, а не сдвигает стадию агента. В "
          "пилотах r04‑1 и r04‑2 действовало фиксированное расписание слотов; исправленный переход относится к следующей "
          "серии (5.6)."),
]

S44_ANCHOR = "а непроверяемый случай не превращается ни в нерелевантный, ни в исключённый успешный эпизод."
BLOCK_44 = [
    ("P", "Для PI_set и любой политики, которая может воздерживаться, вместе сообщаются четыре величины: доля выполненных "
          "действий и доля a0; релевантность среди проверяемых действий; число релевантных действий на общем наборе "
          "возможностей вмешательства; последствия для штатного клиента. Парный расчёт исключает случаи с неопределённой "
          "релевантностью, в том числе a0, поэтому условная доля релевантных действий может расти за счёт воздержания; "
          "общий знаменатель показывает этот обмен между результативностью действия и частотой его выполнения."),
]
S44_DELTA_ANCHOR = "Граница δ, уровень доверия и правило множественных сравнений фиксируются до основной серии с обоснованием."
S44_DELTA_ADD = (" Подтверждающий вывод закрепляется за главным контрастом PI_phase против Prule при точном оракуле; поправка "
                 "на три контраста (0,05/3) не распространяется на плечи ε, ρ и ρ₀, которые представляются как вторичные "
                 "сравнения и анализ чувствительности, а обоснование останова серии по несогласованным парам главного "
                 "контраста на другие контрасты не переносится. Единицей служит семья с собственным зерном, независимая по "
                 "построению; исключение семей с неопределённой релевантностью закреплено в протоколе до серии и "
                 "сопровождается анализом чувствительности к неопределённым R.")

S45_OLD = ("Размер основной серии обосновывается требуемой точностью парной разности, минимально существенным эффектом и "
           "частотой несогласованных пар по пилоту.")
S45_NEW = ("Размер основной серии обосновывается точным двусторонним знаковым тестом на несогласованных парах главного "
           "контраста при уровне 0,05/3 и мощности 0,8 под допущением о доле пар в пользу PI_phase π = 0,75; наблюдённая в "
           "пилоте единичная доля плановой не является. Для этого нужны 40 несогласованных пар; так как сбор останавливается "
           "после целого блока из семи условий, а мощность дискретного теста по числу пар не монотонна (40 пар — 0,821, 41 — "
           "0,794, 42 — 0,766, 43–49 — не ниже 0,81), порог останова установлен в 43 пары, предел — 40 блоков по 63 эпизода. По "
           "частоте несогласованных пар пилота r04‑2 (3 из 10 пар с определённой релевантностью; проверяемыми для этого "
           "контраста были пять семей на блок) ориентир составляет около 29 блоков, или 1827 эпизодов на плечо; нижняя граница "
           "доверительного интервала этой частоты даёт 645 пар, поэтому объём не фиксируется одним числом. Правило останова "
           "зависит только от числа несогласованных пар, не от их направления, и условный знаковый тест остаётся точным; все "
           "полученные пары входят в анализ. Если предел достигнут раньше порога, серия завершается по плану, а недостижение "
           "информационного порога указывается в отчёте и заявленная мощность на полученную выборку не переносится.")
S45_OLD2 = "Числовые значения этой будущей серии в настоящей постановке не объявляются установленными."
S45_NEW2 = "Остальные числовые значения этой будущей серии в настоящей постановке не объявляются установленными."

S56_FIG_OLD = "Пилот выполнен на стенде v2 с двумя ресурсами"
S56_FIG_NEW = "Пилот выполнен на стенде v2 (рисунок 1) с двумя ресурсами"
FIG_CAPTION = "Рисунок 1 — Стенд v2 и контур выбора мутации в ревизии r04: наблюдения, гипотезы, контракт состояния, правило выбора и исполнение"
S56_CHECK_PREFIX = "Проверки. Во всех трёх плечах: 98 эпизодов"
BLOCK_56 = [
    ("P", "Протокол пилотов и протокол зарегистрированной серии различаются. В r04‑1 и r04‑2 тестируемый клиент переходил к "
          "обнаружению R2 по фиксированному расписанию слотов, в серии — после k успешных операций на R1 (4.3); "
          "релевантность в пилотах оценена по правилу v2, в серии действует правило v3 с сигнатурой отказа и проверенным "
          "постусловием (4.1). Приведённые ниже числа получены по прежнему протоколу и не пересчитываются; они характеризуют "
          "механизм, а не заменяют серию. PI_set в пилотах не участвовала: её поведение измеряется в плечах ρ и ρ₀ основной "
          "серии вместе с четырьмя величинами раздела 4.4."),
]

CONCL_ANCHOR = "Для каталога двух зависимостей без различения приобретения и использования эквивалентность PI и прямого правила Prule"
BLOCK_CONCL = [
    ("P", "Для неоднозначного состояния — множества допустимых фаз — введено формальное расширение PI_set: объединение активных "
          "гипотез, вето при возможной штатной работе, допустимая информационная ничья и отказ без информационного основания "
          "вместо резерва; его поведение измеряется в отдельных плечах неоднозначности, а подтверждающее сравнение остаётся за "
          "основным вариантом PI_phase против Prule при точном оракуле. План зарегистрированной серии задан явно: точный "
          "знаковый тест на несогласованных парах, порог останова 43 пары после целого блока, предел 40 блоков; результаты "
          "серии в настоящей редакции не приводятся."),
]
REF8_OLD = "Черновик, 07.11.2026, ветка lab03-r04-claude"
REF8_NEW = "Черновик, 08.11.2026, ветка lab03-r04-claude"

# ----------------------------------------------------------------------------- machinery
z = zipfile.ZipFile(SRC)
doc = z.read("word/document.xml").decode("utf-8")
b0, b1 = doc.index("<w:body>") + 8, doc.rindex("</w:body>")
body = doc[b0:b1]
items = re.findall(r"<w:p[ >].*?</w:p>|<w:p/>|<w:tbl>.*?</w:tbl>|<w:sectPr.*?</w:sectPr>", body, flags=re.S)
assert "".join(items) == body, "body is not a plain sequence of paragraphs, tables and sectPr"


def text(x):
    return "".join(re.findall(r"<w:t(?: [^>]*)?>([^<]*)</w:t>", x))


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def find(needle, start=0):
    hits = [i for i in range(start, len(items)) if needle in text(items[i])]
    assert len(hits) == 1, (needle[:50], hits)
    return hits[0]


def runs(t):
    """Body runs; 'Δ_R' / 'Δ_Y' become Δ with a real subscript."""
    out = []
    for piece in re.split(r"(Δ_[RY])", t):
        if not piece:
            continue
        if re.fullmatch(r"Δ_[RY]", piece):
            out.append(f'<w:r><w:rPr/><w:t>Δ</w:t></w:r><w:r><w:rPr><w:vertAlign w:val="subscript"/></w:rPr><w:t>{piece[-1]}</w:t></w:r>')
        else:
            out.append(f'<w:r><w:rPr/><w:t xml:space="preserve">{esc(piece)}</w:t></w:r>')
    return "".join(out)


def xml(block):
    kind = block[0]
    if kind == "P":
        return f'<w:p><w:pPr><w:jc w:val="both"/></w:pPr>{runs(block[1])}</w:p>'
    if kind == "CAP":
        return f'<w:p><w:pPr><w:pStyle w:val="Caption"/></w:pPr><w:r><w:t>{esc(block[1])}</w:t></w:r></w:p>'
    if kind == "RAW":
        return block[1]
    raise ValueError(kind)


def edit(i, old, new):
    """Replace a sentence inside paragraph i. Raw XML first; if the runs split it, the paragraph is rebuilt
    from its text with the first run's properties (subscript Δ_R/Δ_Y tokens restored through runs())."""
    raw = items[i]
    if raw.count(esc(old)) == 1:
        items[i] = raw.replace(esc(old), esc(new), 1)
        return "raw"
    t = text(raw)
    assert t.count(old) == 1, (i, old[:50], t.count(old))
    ppr = re.search(r"<w:pPr>.*?</w:pPr>", raw, flags=re.S)
    ppr = ppr.group(0) if ppr else ""
    rpr = re.search(r"<w:r>(?:<w:rPr>.*?</w:rPr>)?", raw, flags=re.S)
    rpr = re.search(r"<w:rPr>.*?</w:rPr>", rpr.group(0), flags=re.S) if rpr else None
    rpr = rpr.group(0) if rpr else "<w:rPr/>"
    new_text = t.replace(old, new, 1).replace("ΔR", "Δ_R").replace("ΔY", "Δ_Y")
    body_runs = runs(new_text).replace("<w:rPr/>", rpr)
    items[i] = f"<w:p>{ppr}{body_runs}</w:p>"
    return "rebuilt"


def set_cells(row, texts):
    cells = re.findall(r"<w:tc>.*?</w:tc>", row, flags=re.S)
    assert len(cells) == len(texts)
    out = row
    for c, t in zip(cells, texts):
        n = [0]

        def sub(m):
            n[0] += 1
            return m.group(1) + (esc(t) if n[0] == 1 else "") + m.group(2)
        nc = re.sub(r"(<w:t(?: [^>]*)?>)[^<]*(</w:t>)", sub, c)
        assert n[0] >= 1 and text(nc) == t
        out = out.replace(c, nc, 1)
    return out


log = []
# --- 2.2: time-ordered "used"
i = find(S22_ANCHOR)
log.append(("2.2", edit(i, S22_ANCHOR, S22_ADD + S22_ANCHOR)))
# --- 3.3: PI_set extension after the reserve paragraph
i33 = find(S33_ANCHOR)
# --- 4.2: table 5 rows, reserve sentence, oracle arms
t5 = find("Назначение вариантов основной сравнительной проверки")
tbl = next(j for j in range(t5, t5 + 4) if items[j].startswith("<w:tbl>"))
rows5 = re.findall(r"<w:tr>.*?</w:tr>", items[tbl], flags=re.S)
pi_row = [r for r in rows5 if text(re.findall(r"<w:tc>.*?</w:tc>", r, flags=re.S)[0]) == "PI_phase"]
assert len(pi_row) == 1
items[tbl] = items[tbl].replace(pi_row[0], pi_row[0] + "".join(set_cells(pi_row[0], r) for r in T5_NEW_ROWS), 1)
log.append(("4.2 таблица 5", "rows +2"))
i = find(S42_RESERVE_ANCHOR)
log.append(("4.2 резерв", edit(i, S42_RESERVE_ANCHOR, S42_RESERVE_ANCHOR + S42_RESERVE_ADD)))
i = find(S42_ORACLE_ANCHOR)
log.append(("4.2 оракул", edit(i, S42_ORACLE_ANCHOR, S42_ORACLE_ANCHOR + S42_ORACLE_ADD)))
# --- 4.3: agent protocol paragraph after the conditions paragraph
i43 = find(S43_ANCHOR)
# --- 4.4 / 4.5
i44 = find(S44_ANCHOR)
i = find(S44_DELTA_ANCHOR)
log.append(("4.4 δ", edit(i, S44_DELTA_ANCHOR, S44_DELTA_ANCHOR + S44_DELTA_ADD)))
i = find(S45_OLD)
log.append(("4.5 размер", edit(i, S45_OLD, S45_NEW)))
log.append(("4.5 остальные", edit(i, S45_OLD2, S45_NEW2)))
# --- 5.6: figure reference, figure, protocol paragraph
i56 = find(S56_FIG_OLD)
log.append(("5.6 рисунок", edit(i56, S56_FIG_OLD, S56_FIG_NEW)))
i56c = find(S56_CHECK_PREFIX)
# --- conclusion, reference
iconcl = find(CONCL_ANCHOR)
i = find(REF8_OLD)
log.append(("[8]", edit(i, REF8_OLD, REF8_NEW)))

# --- figure 1: inline picture sized to the text width (page 11906 - margins 1417 - 850 = 9639 twips)
png = pathlib.Path(PNG).read_bytes()
pw, ph = struct.unpack(">II", png[16:24])
CX = 6100000
CY = int(CX * ph / pw)
RID = "rId100"
DRAWING = (
    '<w:p><w:pPr><w:keepNext/><w:spacing w:before="120" w:after="60"/><w:ind w:firstLine="0"/><w:jc w:val="center"/></w:pPr>'
    '<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0" '
    'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
    'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
    'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
    f'<wp:extent cx="{CX}" cy="{CY}"/><wp:docPr id="1" name="Рисунок 1"/>'
    '<wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr>'
    '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic>'
    '<pic:nvPicPr><pic:cNvPr id="0" name="article3_lab03_r04_architecture.png"/><pic:cNvPicPr/></pic:nvPicPr>'
    f'<pic:blipFill><a:blip r:embed="{RID}"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
    f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{CX}" cy="{CY}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
    '</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>')
FIG_CAP = ('<w:p><w:pPr><w:pStyle w:val="Caption"/><w:ind w:firstLine="0"/><w:jc w:val="center"/></w:pPr>'
           f'<w:r><w:t>{esc(FIG_CAPTION)}</w:t></w:r></w:p>')

INSERT_AFTER = {i33: [xml(b) for b in BLOCK_33], i43: [xml(b) for b in BLOCK_43], i44: [xml(b) for b in BLOCK_44],
                i56: [DRAWING, FIG_CAP], i56c: [xml(b) for b in BLOCK_56], iconcl: [xml(b) for b in BLOCK_CONCL]}
out = []
for k, it in enumerate(items):
    out.append(it)
    out += INSERT_AFTER.get(k, [])
newdoc = doc[:b0] + "".join(out) + doc[b1:]
assert 'xmlns:r=' in newdoc[:3000], "document root must declare the r namespace"
import xml.dom.minidom  # noqa: E402
xml.dom.minidom.parseString(newdoc.encode("utf-8"))

rels = z.read("word/_rels/document.xml.rels").decode("utf-8")
assert RID not in rels
rels = rels.replace("</Relationships>", f'<Relationship Id="{RID}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                                        'relationships/image" Target="media/image1.png"/></Relationships>')
ct = z.read("[Content_Types].xml").decode("utf-8")
if 'Extension="png"' not in ct:
    ct = ct.replace("</Types>", '<Default Extension="png" ContentType="image/png"/></Types>')
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as zo:
    for info in z.infolist():
        if info.filename == "word/document.xml":
            data = newdoc.encode("utf-8")
        elif info.filename == "word/_rels/document.xml.rels":
            data = rels.encode("utf-8")
        elif info.filename == "[Content_Types].xml":
            data = ct.encode("utf-8")
        else:
            data = z.read(info.filename)
        zo.writestr(info, data)
    zo.writestr("word/media/image1.png", png)
print("docx:", OUT, "| items", len(items), "->", len(out), "| tables", newdoc.count("<w:tbl>"), "| oMath", newdoc.count("<m:oMath"),
      "| drawings", newdoc.count("<w:drawing"), "| edits", log)

# ----------------------------------------------------------------------------- markdown
if MD:
    def md(block):
        return block[1] + "\n"

    def section(title, blocks, note=None):
        return "## " + title + "\n\n" + (note + "\n\n" if note else "") + "\n".join(md(b) for b in blocks) + "\n---\n\n"

    def swap(title, old, new):
        return f"## {title}\n\nБыло: «{old}»\n\nСтало: «{new}»\n\n---\n\n"

    def add(title, anchor, text_):
        return f"## {title}\n\nПосле «{anchor}» добавлено:\n\n{text_.strip()}\n\n---\n\n"
    parts = ["# Статья 3, редакция v0.4.3: изменения относительно v0.4.2\n\n"
             "Основа: article3_v0.4.2.docx (7 ноября 2026). v0.4.3 = решения 8 ноября 2026 (третий круг ревью и решение автора): "
             "PI_phase — основной вариант и основное подтверждающее сравнение; PI_set — короткое формальное расширение метода для "
             "неоднозначного состояния (3.3) с отдельным контролем PI_set_reserve и плечами ρ, ρ₀ в 4.2; определение «использовано» "
             "по порядку времени (2.2); протокол агента с переходом по k успехам (4.3, 5.6); явный план зарегистрированной серии "
             "(4.4, 4.5); рисунок 1 в 5.6; заключение; ссылка [8]. Файл генерируется скриптом build_article3_v0.4.3.py из тех же "
             "блоков, из которых собирается article3_v0.4.3.docx. Результатов новой серии в редакции нет.\n\n---\n\n",
             add("2.2, абзац о приобретении и использовании", S22_ANCHOR[:60] + "…", "(перед этим предложением) " + S22_ADD),
             section("3.3, после абзаца о резервном правиле: расширение PI_set", BLOCK_33),
             "## 4.2, таблица 5: после строки PI_phase добавлены две строки\n\n"
             + "\n".join("| " + " | ".join(r) + " |" for r in T5_NEW_ROWS) + "\n\n---\n\n",
             add("4.2, абзац о резерве", S42_RESERVE_ANCHOR, S42_RESERVE_ADD),
             add("4.2, абзац об оракуле", S42_ORACLE_ANCHOR, S42_ORACLE_ADD),
             section("4.3, после абзаца о наборе условий: протокол агента", BLOCK_43),
             section("4.4, после абзаца о знаменателях: четыре величины для PI_set", BLOCK_44),
             add("4.4, абзац о δ и множественных сравнениях", S44_DELTA_ANCHOR, S44_DELTA_ADD),
             swap("4.5, размер основной серии", S45_OLD, S45_NEW) + swap("4.5, последнее предложение", S45_OLD2, S45_NEW2),
             swap("5.6, первое предложение", S56_FIG_OLD, S56_FIG_NEW),
             f"## 5.6, рисунок 1 после первого абзаца\n\n{FIG_CAPTION}\n\nФайл: article3_v0.4_assets/article3_lab03_r04_architecture.png (SVG рядом).\n\n---\n\n",
             section("5.6, после абзаца «Проверки»: протокол пилотов и протокол серии", BLOCK_56),
             section("Заключение, после абзаца об эквивалентности", BLOCK_CONCL),
             swap("Библиографический список, [8]", REF8_OLD, REF8_NEW)]
    pathlib.Path(MD).write_text("".join(parts), encoding="utf-8", newline="\n")
    print("markdown:", MD)
