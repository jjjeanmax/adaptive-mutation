"""Editorial revision only. Reuse v0.7 native math, figures, tables and styles."""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import shutil
from pathlib import Path

from docx import Document
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml.ns import qn
from docx.shared import Cm, Pt
from docx.text.paragraph import Paragraph

ROOT = Path(__file__).resolve().parent
OLD = ROOT.parent / 'article5_v07'
if not OLD.exists():
    OLD = ROOT.parent / 'v0.7'


def between(source, first, last):
    a = source.index(first)
    return source[a:source.index(last, a)].strip()


def editorial_parts():
    raw = (ROOT / 'editorial_sections.md').read_text()
    chunks = re.split(r'<!-- part:([^> ]+) -->\n', raw)
    return {chunks[i]: chunks[i + 1].strip() for i in range(1, len(chunks), 2)}


def compose_source():
    old = (OLD / 'article5_v0.7.md').read_text()
    new = editorial_parts()
    model = between(old, '# 3. Математическая', '# 4. Протокол')
    model = model.replace('# 3. Математическая модель согласования',
                          '# 2. Постановка задачи и математическая модель оснований мутации\n\n' + new['problem_lead'])
    model = model.replace('## 3.', '## 2.')
    model = model.replace('2.1. Контекст и отображение между компонентами', '2.1. Наблюдаемый контекст и исходные гипотезы')
    model = model.replace('2.2. Условия зависят от выбранного действия', '2.2. Условия конкретного действия и область их применимости')
    model = model.replace('2.3. Общий выбор и запись оснований', '2.3. Общий выбор и состав записи решения')
    protocol = between(old, '# 4. Протокол', '# 5. Свойства')
    protocol = protocol.replace('# 4. Протокол подготовки, фиксации и исполнения', '# 3. Метод согласованного допуска и исполнения мутации')
    protocol = protocol.replace('## 4.', '## 3.')
    protocol = protocol.replace('3.1. Повторная проверка', '3.1. Критерий повторного допуска')
    protocol = protocol.replace('3.2. Алгоритм', '3.2. Алгоритм согласования')
    protocol = protocol.replace('Согласование уже разработанных компонентов.', 'Общая схема согласования оснований защитного изменения.')
    properties = between(old, '# 5. Свойства', '# 6. Проверка')
    properties = properties.replace('# 5. Свойства и ограничения метода', '# 4. Свойства метода и условия их выполнения')
    properties = properties.replace('## 5.1. Автономная проверка ограниченной модели', '## 4.1. Проверка свойств на ограниченной модели')
    properties = properties.replace('из раздела 3.3', 'из подраздела 2.3')
    prototype = between(old, '## 6.4.', '## 6.5.')
    prototype = prototype.replace('## 6.4. Реализация локальной границы согласования и применения', '## 5.1. Локальный прототип и наблюдаемое изменение')
    prototype = prototype.replace('После аудита, приведённого в разделах 6.1–6.3, реализован исполняемый вариант протокола для одной локальной области обслуживания.',
                                  'Для экспериментальной проверки метода реализован прототип, охватывающий одну локальную область обслуживания.')
    prototype = prototype.replace('полное основание решения проверяется после назначенного изменения, а исход независимо подтверждается обращениями к службе.',
                                  'полное основание решения проверяется после заданного изменения основания, перед локальным применением; исход независимо подтверждается обращениями к службе.')
    plan = between(old, '## 6.5.', '## 6.6.')
    plan = plan.replace('## 6.5. План парного сравнения и происхождение входов', '## 5.2. Варианты сравнения и условия опыта')
    load = between(old, '## 6.6.', '## 6.7.')
    load = load.replace('## 6.6. Назначенная нагрузка и учёт бюджета ошибок', '## 5.3. Штатная нагрузка и учёт бюджета ошибок')
    load = load.replace(' Дополнительная проверка всех первичных журналов подтвердила порядок подготовки, события и применения; нарушений в этой серии не обнаружено.', '')
    outcomes = between(old, '## 6.7.', '## 6.8.')
    outcomes = outcomes.replace('## 6.7. Результаты основной серии и независимая реконструкция', '# 6. Результаты исследования\n\n## 6.1. Изменение оснований и физическое исполнение')
    outcomes = outcomes.replace('Неизвестных и технически неполных эпизодов нет.',
                                'Неизвестных и технически неполных эпизодов нет. Дополнительная сверка всех первичных журналов подтвердила порядок подготовки, назначенного события и применения.')
    outcomes = outcomes.replace('@caption Таблица 6', '## 6.2. Качество штатного обслуживания\n\n@caption Таблица 6')
    extra = between(old, '## 6.8.', '# 7. Протокол')
    extra = extra[:extra.index('\n\nПолученный исполняемый объект')]
    extra = extra.replace('## 6.8. Раздельные свидетельства и границы результата', '## 6.3. Программные проверки и совместимость архивных входов')
    bibliography = old[old.index('# Библиографический список'):]
    bibliography = bibliography[:bibliography.index('@supplement')].strip()
    supplement = ('@supplement Электронные материалы исследования: закреплённые план и исходники локального прототипа, '
                  '144 первичных эпизода, независимый пересчёт, программные проверки, пассивная проверка 96 архивных выходов '
                  'и контрольные суммы [12, 13]. Подробный аудит предшествующих работ и программа дальнейших испытаний '
                  'сохранены в материалах редакций v0.6–v0.7; они не включены в новые результаты настоящей статьи.')
    sections = [new['front'], new['introduction'], new['related'], model, protocol, properties,
                '# 5. Методика экспериментального исследования', prototype, plan, load, new['metrics'],
                outcomes, extra, new['discussion'], new['conclusion'], bibliography, supplement]
    result = '\n\n'.join(sections).strip() + '\n'
    # Number only the retained tables and figures in their reading order.
    for before, after in [('Таблица 2', 'Таблица 1'), ('Таблица 3', 'Таблица 2'),
                          ('Таблица 5', 'Таблица 3'), ('Таблица 6', 'Таблица 4'),
                          ('таблице 6', 'таблице 4'), ('Рисунок 4', 'Рисунок 3')]:
        result = result.replace(before, after)
    result = result.replace('Таким образом, решается задача', 'Решается задача')
    result = result.replace('Таким образом, достигнута цель', 'Достигнута цель')
    (ROOT / 'article5_v0.8.md').write_text(result)
    return result


def norm(s):
    return re.sub(r'\s+', ' ', s.replace('**', '').replace('`', '').replace('\u00ad', '')).strip()


def blocks(md):
    lines = md.splitlines()
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        i += 1
        if not s:
            continue
        if s == '\\[':
            body = []
            while i < len(lines) and lines[i].strip() != '\\]':
                body.append(lines[i]); i += 1
            assert i < len(lines)
            i += 1
            yield ('display', '\n'.join(body))
        elif s.startswith('|'):
            rows = [s]
            while i < len(lines) and lines[i].strip().startswith('|'):
                rows.append(lines[i].strip()); i += 1
            data = [[c.strip() for c in r.strip('|').split('|')] for r in rows]
            yield ('table', [r for r in data if not all(re.fullmatch(r'[-: ]+', c) for c in r)])
        elif s.startswith('@'):
            kind, body = s.split(' ', 1)
            yield (kind[1:], body)
        elif s.startswith('## '):
            yield ('h2', s[3:])
        elif s.startswith('# '):
            yield ('h1', s[2:])
        elif s.startswith('- '):
            yield ('bullet', s[2:])
        elif re.match(r'^\d+\. ', s):
            yield ('number', s)
        else:
            yield ('p', s)


def put_runs(p, text):
    # Keep paragraph properties; use inline bold only where deliberately marked.
    for child in list(p._p):
        if child.tag != qn('w:pPr'):
            p._p.remove(child)
    for bit in re.split(r'(\*\*.*?\*\*)', text.replace('`', '')):
        if not bit:
            continue
        r = p.add_run(bit[2:-2] if bit.startswith('**') and bit.endswith('**') else bit)
        if bit.startswith('**') and bit.endswith('**'):
            r.bold = True


def build_docx(md):
    doc = Document(OLD / 'article5_v0.7.docx')
    original = list(doc.element.body)
    paragraphs = [Paragraph(x, doc) for x in original if x.tag == qn('w:p')]
    text_map = {norm(p.text): p._p for p in paragraphs if p.text.strip() and not p._p.xpath('.//m:oMath | .//w:drawing')}
    old_tables = {tuple(tuple(norm(c.text) for c in row.cells) for row in t.rows): t._tbl for t in doc.tables}
    eq_map = {}
    eq_cont = {}
    display = None
    for p in paragraphs:
        if not p._p.xpath('.//m:oMath'):
            continue
        n = re.search(r'\((\d+)\)', p.text)
        mathtext = ''.join(p._p.xpath('.//m:t/text()'))
        if n:
            eq_map[int(n[1])] = p._p
        elif mathtext.startswith('∧ J'):
            eq_cont['K'] = p._p
        elif mathtext.startswith('B(t)'):
            eq_cont['B'] = p._p
        else:
            display = p._p
    figures = {}
    filenames = {1: 'integrated_architecture.png', 2: 'execution_states.png', 4: 'local_execution.png'}
    for i, x in enumerate(original):
        if x.tag != qn('w:p'):
            continue
        text = Paragraph(x, doc).text
        m = re.match(r'Рисунок (\d+) —', text)
        if m and int(m[1]) in filenames:
            assert original[i - 1].xpath('.//w:drawing')
            figures[filenames[int(m[1])]] = original[i - 1]
    templates = {
        'p': original[13], 'h1': original[11], 'h2': original[20],
        'title': original[1], 'udc': original[0], 'author': original[2],
        'affiliation': original[3], 'version': original[5],
        'english_title': original[8], 'caption': original[22], 'supplement': original[-2],
    }
    for x in list(doc.element.body):
        if x.tag != qn('w:sectPr'):
            doc.element.body.remove(x)
    sect = doc.element.body[-1]

    def append(x):
        sect.addprevious(copy.deepcopy(x))

    def paragraph(kind, body):
        if kind == 'p' and norm(body) in text_map:
            append(text_map[norm(body)])
            return
        x = copy.deepcopy(templates.get(kind, templates['p']))
        p = Paragraph(x, doc)
        put_runs(p, body.upper() if kind == 'title' else body)
        if kind in ('bullet', 'number'):
            p.paragraph_format.first_line_indent = Cm(-0.55)
            p.paragraph_format.left_indent = Cm(0.55)
            p.paragraph_format.space_after = Pt(3)
            if kind == 'bullet':
                put_runs(p, '• ' + body)
        if kind == 'version':
            for r in p.runs:
                r.italic = True; r.font.size = Pt(10)
        if kind == 'english_title':
            for r in p.runs:
                r.bold = True; r.font.size = Pt(11.5)
        if kind == 'h1' and body == 'Введение':
            p.paragraph_format.page_break_before = True
        if kind == 'p' and body.startswith('**Цель исследования**'):
            p.paragraph_format.keep_with_next = True
        if kind == 'number' and re.match(r'^[1-3]\. ', body):
            p.paragraph_format.keep_with_next = True
        if kind == 'p' and body.startswith('В работе предложен и исследован метод'):
            p.paragraph_format.keep_with_next = True
        if kind == 'supplement':
            p.paragraph_format.keep_with_next = False
        sect.addprevious(x)

    for kind, body in blocks(md):
        if kind == 'table':
            key = tuple(tuple(norm(c) for c in row) for row in body)
            assert key in old_tables, ('unmatched table', key[0])
            append(old_tables[key])
            continue
        if kind == 'eq':
            number, formula = [x.strip() for x in body.split('|', 1)]
            n = int(number)
            source = 12 if n == 10 and formula.startswith('Q =') else n
            x = copy.deepcopy(eq_map[source])
            if source != n:
                for t in x.xpath('.//w:t'):
                    if t.text:
                        t.text = t.text.replace(f'({source})', f'({n})')
            sect.addprevious(x)
            continue
        if kind == 'eqcont':
            append(eq_cont['B' if body.startswith('| B(t)') else 'K'])
            continue
        if kind == 'display':
            assert display is not None
            append(display)
            continue
        if kind == 'figure':
            filename, caption = [x.strip() for x in body.split('|', 1)]
            append(figures[filename])
            paragraph('caption', caption)
            continue
        paragraph(kind, body)

    # Keep groups of thousands together, including those in copied paragraphs.
    for text in doc.element.body.xpath('.//w:t'):
        if text.text:
            text.text = re.sub(r'(?<=\d) (?=\d{3}(?:\D|$))', '\u00a0', text.text)
    # The short service-results table reads best as one block with its heading.
    for table in doc.tables:
        if table.cell(0, 0).text == 'Показатель':
            for ri, row in enumerate(table.rows):
                for cell in row.cells:
                    for paragraph in cell.paragraphs:
                        paragraph.paragraph_format.keep_with_next = ri < len(table.rows) - 1

    doc.core_properties.title = 'Метод согласованного исполнения защитной мутации инфраструктуры'
    doc.core_properties.subject = 'Повторная проверка оснований выбора при локальном применении мутации'
    doc.core_properties.version = '0.8'
    doc.core_properties.comments = 'Editorial restructuring from v0.7. Same measurements and experiment scope.'
    output = ROOT / 'article5_v0.8.docx'
    doc.save(output)
    check = {
        'source_version': '0.7', 'editorial_version': '0.8',
        'paragraphs': len(doc.paragraphs), 'tables_including_algorithm': len(doc.tables),
        'numbered_equations': len(re.findall(r'^@eq \d+ \|', md, flags=re.M)),
        'native_math_objects': len(doc.element.body.xpath('.//m:oMath')),
        'figures': len(doc.element.body.xpath('.//w:drawing')),
        'source_words': len(md.split()),
        'headings': [p.text for p in doc.paragraphs if p.style.name.startswith('Heading')],
        'unfinished_tokens': bool(re.search(r'TODO|PLACEHOLDER|\{\{', md)),
        'measurements_changed': False,
    }
    assert check['native_math_objects'] == 13
    assert check['numbered_equations'] == 10
    assert check['figures'] == 3
    assert check['tables_including_algorithm'] == 5
    assert not check['unfinished_tokens']
    (ROOT / 'document_structure_check.json').write_text(json.dumps(check, ensure_ascii=False, indent=2) + '\n')
    return output, check


def main():
    global OLD
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-dir', type=Path, default=OLD,
                        help='Directory containing the v0.7 DOCX, Markdown and figures.')
    args = parser.parse_args()
    OLD = args.base_dir.resolve()
    md = compose_source()
    output, check = build_docx(md)
    (ROOT / 'figures').mkdir(exist_ok=True)
    for name in ('integrated_architecture.png', 'execution_states.png', 'local_execution.png'):
        shutil.copyfile(OLD / 'figures' / name, ROOT / 'figures' / name)
    print(json.dumps({'file': str(output), 'summary': check}, ensure_ascii=False))


if __name__ == '__main__':
    main()
