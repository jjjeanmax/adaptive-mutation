"""Reproduce the W-Q3 supplement from the registered physical captures and report."""
from argparse import ArgumentParser
from collections import Counter
from decimal import Decimal
import gzip
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor


HERE = Path(__file__).resolve().parent
LAB = HERE.parent / 'experiments/article2-attack-state-lab-v02/workflow_queue_lineage'
MEASURED = LAB / 'measured'
TITLE = 'Как очередь позволяет различить заявки с одинаковой суммарной нагрузкой'


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def inspect(report):
    registration = LAB / 'registration.json'
    assert digest(registration) == report['registration_sha256']
    for path, pin in json.loads(registration.read_bytes())['files'].items():
        assert digest(LAB / path) == pin
    counts = Counter()
    for name, pin in report['input_sha256'].items():
        file = MEASURED / name
        assert digest(file) == pin
        with gzip.open(file, 'rt', encoding='utf-8') as f:
            data = json.load(f)
        history = {}
        crossings = set()
        for _, actor, _, _, _, _, items in data['reads']:
            for code, key, depth in items:
                scope = actor, code, key
                if history.get(scope) == 4 and depth == 3:
                    crossings.add(scope)
                history[scope] = depth
        for _, code, _ in crossings:
            counts['four_to_three', code] += 1
        for _, code, pages, *_ in data['calls']:
            counts['submitted_four', code] += pages == 4
        episodes = set()
        for _, actor, mode, tick, _, a, b, basis in data['events']:
            if mode != 'q3':
                continue
            for code, point in zip('AB', (a, b)):
                if basis[code].endswith('_unresolved'):
                    counts['unresolved', code] += 1
                    assert point == 0
                    matches = [r for r in data['calls'] if
                               r[0] == actor and r[1] == code and r[2] == 3 and r[5] <= tick < r[6]]
                    if matches:
                        counts['unresolved_active', code] += 1
                    for row in matches:
                        episodes.add((actor, code, row[3]))
        for _, code, _ in episodes:
            counts['affected_requests', code] += 1
    return counts


def setup():
    d = Document()
    section = d.sections[0]
    section.page_width, section.page_height = Cm(21), Cm(29.7)
    section.left_margin, section.right_margin = Cm(2.4), Cm(2)
    section.top_margin, section.bottom_margin = Cm(2.0), Cm(1.9)
    section.header_distance, section.footer_distance = Cm(.95), Cm(.8)
    for name, size in [('Normal', 12), ('Heading 1', 18), ('Heading 2', 13), ('Caption', 11)]:
        style = d.styles[name]
        style.font.name, style.font.size = 'Times New Roman', Pt(size)
        style.font.color.rgb = RGBColor.from_string('212429')
        style.paragraph_format.line_spacing = 1.12
        style.paragraph_format.space_before = Pt(0)
        style.paragraph_format.space_after = Pt(6)
    header = section.header.paragraphs[0]
    header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    header.add_run('Статья 2  ·  v0.28     /     Экспериментальное приложение v1.0').font.size = Pt(9.5)
    footer = section.footer.paragraphs[0]
    footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
    footer.add_run('Lab02   ·   W-Q3   ·   ').font.size = Pt(9.5)
    field = OxmlElement('w:fldSimple')
    field.set(qn('w:instr'), 'PAGE')
    footer._p.append(field)
    d.core_properties.title = TITLE
    d.core_properties.subject = 'Проспективное сравнение W-Q2 и W-Q3'
    d.core_properties.author = 'Исследовательская группа Lab02'
    return d


def table(d, title, labels, widths, rows):
    cap = d.add_paragraph(style='Caption')
    cap.paragraph_format.keep_with_next = True
    cap.paragraph_format.space_after = Pt(3)
    cap.add_run(title).bold = True
    t = d.add_table(rows=0, cols=len(widths))
    t.style = 'Table Grid'
    t.autofit = False
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for col, width in zip(t.columns, widths):
        col.width = Cm(width)
    for index, values in enumerate([labels, *rows]):
        row = t.add_row()
        for cell, width, value in zip(row.cells, widths, values):
            cell.width = Cm(width)
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
            p = cell.paragraphs[0]
            p.paragraph_format.line_spacing = 1.02
            p.paragraph_format.space_before = p.paragraph_format.space_after = Pt(2.6)
            r = p.add_run(str(value))
            r.font.name, r.font.size = 'Times New Roman', Pt(11)
            if index == 0:
                r.bold = True
                shade = OxmlElement('w:shd')
                shade.set(qn('w:fill'), 'E7EBEE')
                cell._tc.get_or_add_tcPr().append(shade)
    gap = d.add_paragraph()
    gap.paragraph_format.line_spacing = Pt(4)
    gap.paragraph_format.space_after = Pt(0)


def rate(n, denominator):
    return '{:.2f}'.format(100*n/denominator).replace('.', ',')


def ms(ns):
    return format(Decimal(str(ns)) / 1_000_000, 'f').replace('.', ',')


def one_request():
    with gzip.open(MEASURED / 'g00.json.gz', 'rt', encoding='utf-8') as f:
        group = json.load(f)
    sample = min((r for r in group['calls'] if r[:3] == [0, 'A', 4]), key=lambda r:r[4])
    start, end = sample[4], sample[7]
    reads = [r for r in group['reads'] if r[1] == 0 and start-20_000_000 <= r[4] <= end+20_000_000]
    token = next(t for r in reads if start<=r[4]<end for c,t,n in r[6] if c=='A' and n==4)
    xs = [(r[4]-start)/1_000_000 for r in reads]
    depth = [next((n for _,t,n in r[6] if t==token),0) for r in reads]
    fig, (upper, lower) = plt.subplots(2, 1, figsize=(7.1, 2.15), sharex=True,
                                      gridspec_kw={'height_ratios':[1.35,1]}, constrained_layout=True)
    upper.step(xs, depth, where='post', color='#272e35', lw=1.6)
    upper.set(ylabel='Страниц', yticks=[0,1,2,3,4], ylim=(-.2,4.35))
    for mode, marker, name in [('q2','o','W-Q2'),('q3','s','W-Q3')]:
        pts = [(t, a) for _, actor, variant, t, _, a, _, _ in group['events']
               if actor==0 and variant==mode and start-15_000_000<=t<=end+15_000_000]
        lower.scatter([(t-start)/1_000_000 for t,_ in pts], [v for _,v in pts], marker=marker,
                      s=31 if mode=='q2' else 12, facecolor='white' if mode=='q2' else '#272e35',
                      edgecolor='#272e35', linewidth=1.1, label=name)
    lower.set(ylabel='Ответ', yticks=[0,1], xlabel='Время от начала вызова, мс', xlim=(-15,130),ylim=(-.24,1.24))
    lower.legend(loc='center left', bbox_to_anchor=(1,.5), frameon=False, fontsize=8)
    for ax in (upper, lower):
        ax.spines[['top','right']].set_visible(False)
        ax.grid(axis='y', color='#d9dcde', linewidth=.6)
        ax.tick_params(labelsize=8, length=2)
    picture = BytesIO()
    fig.savefig(picture, format='png', dpi=240)
    plt.close(fig)
    picture.seek(0)
    return picture


def build():
    r = json.loads((MEASURED / 'result.json').read_bytes())
    counts = inspect(r)
    d = setup()
    p = d.add_paragraph
    matrix, sessions = r['tick_confusion'], r['sessions_by_code']
    raw_cases, basis = r['tick_confusion_by_concurrent_call_page_counts'], r['decision_basis']
    times = r['local_receiver_delivery_ns']
    n = r['registered_ticks_per_arm']
    d.add_heading(TITLE, 1)
    p('Могут ли три страницы в очереди принадлежать двум коротким заявкам или одной длинной? Если защитный контроллер использует объём очереди как признак активности, в этих случаях он рискует приписать сеансу работу, которой в нём нет. В опыте проверено, помогает ли наблюдение каждой заявки с момента поступления.')
    d.add_heading('1. Что обозначает единица', 2)
    p('Единица для ресурса означает, что в рассматриваемом сеансе сейчас выполняется хотя бы одна заявка ровно на три страницы. Для A страница содержит две записи каталога Linux, для B — 64 байта файла. Эталон задаёт вызывающий процесс по интервалам входа и возврата и подтверждённому числу прочитанных страниц. Два ресурса могут быть активны одновременно.')
    p('W-Q2 применяет ранее обученную модель к агрегатам очереди. W-Q3 применяет заранее заданное детерминированное правило. Источник передаёт полный снимок очереди сеанса, номер версии и для каждой заявки ресурс, непрозрачный идентификатор и число оставшихся страниц, включая исполняемую. Все страницы одной заявки поступают атомарно.')
    table(d, 'Таблица П1. Как последовательные полные снимки меняют решение W-Q3',
          ['Что видно у одного ресурса', 'Основание и двоичный выход'], [6.8, 9.8], [
              ('Два разных идентификатора, у одного 2 страницы, у другого 1',
               '0. Длины разных заявок учитываются раздельно.'),
              ('Один идентификатор сначала имел 4 страницы, затем осталось 3',
               '0. Четыре страницы при поступлении исключают эту заявку.'),
              ('После отсутствия появился идентификатор с 3 страницами. Рядом есть другая работа',
               '1 до исчезновения этой заявки. Другая работа может продолжаться после её завершения.'),
              ('После разрыва связь восстановилась. В первом снимке у заявки осталось 1, 2 или 3 страницы',
               'Изначальная длина неизвестна. При отсутствии иной подтверждённой цели выход 0 с указанием причины.'),
          ])
    p('Появление устанавливается по двум соседним версиям. Для решения на момент t допустимы только снимки, полученные строго раньше t. После пропуска версии или устаревания снимка текущая глубина не позволяет восстановить пропущенное начало. Нулевой ответ с такой причиной сохраняется отдельно от наблюдаемого отсутствия работы.')
    d.add_page_break()
    d.add_heading('2. Что изменилось на общей сетке', 1)
    p(f'В {r["groups"]} группах участвовали {r["sessions"]} новых сеанса. На каждый сеанс назначено 150 тактов через 15 мс. В обоих вариантах использованы одни вызовы, снимки и независимые эталонные метки. Каждый вариант выдал {n} пар A/B, по одной на каждый запланированный такт. Эталон разрешён для всех {2*n} значений A/B на вариант.')
    table(d, 'Таблица П2. Решения по всем тактам, включая отключение источника',
          ['Вариант', 'Ресурс', 'Верные 1', 'Пропуски', 'Ложные 1', 'Верные 0', 'Полнота, %'],
          [2.4, 1.8, 2.5, 2.5, 2.5, 2.5, 2.4], [
              (m.upper().replace('Q','W-Q'), c, v.get('TP',0), v.get('FN',0), v.get('FP',0), v.get('TN',0),
               rate(v['TP'], v['TP']+v.get('FN',0)))
              for c in 'AB' for m in ['q2','q3'] for v in [matrix[f'{m}/{c}/all']]
          ])
    def fp_sessions(mode, c):
        row = sessions[f'{mode}/{c}']
        return f'{row["whole_negative_ever_positive"]}/{row["negative"]}'
    def paired_case(code, key, outcome):
        v2, v3 = [raw_cases[f'{m}/{code}/all/{key}'] for m in ['q2', 'q3']]
        assert sum(v2.values()) == sum(v3.values())
        return f'{v2.get(outcome,0)} → {v3.get(outcome,0)} из {sum(v2.values())}'
    p(f'Целиком отрицательный сеанс содержит ноль трёхстраничных заявок данного ресурса за весь период. Хотя бы одна ложная единица возникла в {fp_sessions("q2","A")} → {fp_sessions("q3","A")} таких сеансов для A и в {fp_sessions("q2","B")} → {fp_sessions("q3","B")} для B. У W-Q3 единичная ложная отметка A пришлась на такт сеанса с целевой заявкой в другое время.')
    table(d,'Таблица П3. Ошибки на тактах с указанными вызовами, W-Q2 → W-Q3',
          ['Одновременные длины заявок', 'Вид ошибки', 'Ресурс A', 'Ресурс B'], [4.6, 3.2, 4.4, 4.4], [
              (label, metric, paired_case('A',key,outcome), paired_case('B',key,outcome))
              for key,label,metric,outcome in [('1,2','2 + 1','Ложная 1','FP'),('4','4','Ложная 1','FP'),
                  ('1,2,3','3 + 2 + 1','Пропуск','FN'),('2,3','3 + 2','Пропуск','FN'),('3,4','3 + 4','Пропуск','FN')]
          ])
    p(f'Строка «4» охватывает все такты четырёхстраничной заявки без других вызовов того же ресурса. Переход остатка с 4 на 3 непосредственно виден у {counts["four_to_three","A"]} из {counts["submitted_four","A"]} четырёхстраничных заявок A и у {counts["four_to_three","B"]} из {counts["submitted_four","B"]} заявок B. При сочетании трёхстраничной заявки с фоном W-Q3 дополнительно пропустил пять тактов B.')
    figure = p()
    figure.paragraph_format.space_after = Pt(1)
    figure.add_run().add_picture(one_request(), width=Cm(15.4))
    p('Рис. П1. Первая четырёхстраничная заявка A первого сеанса в группе 0. Вверху показан остаток по принятым снимкам, внизу — ответы в назначенных тактах. Эталон трёхстраничной операции на всём отрезке равен нулю.', style='Caption')
    d.add_page_break()
    d.add_heading('3. Пропущенное начало и срок доставки', 1)
    p('В каждом сеансе источник отключали после 1530 мс и восстанавливали после 1755 мс. До отключения и после восстановления обычный опрос проводился каждые 4 мс, дополнительно отправлялись снимки при изменении очереди. Максимальный допустимый возраст снимка составлял 18 мс. Обе процедуры использовали одни монотонные часы Linux.')
    def hit(mode, c, phase):
        row = matrix[f'{mode}/{c}/{phase}']
        return f'{row.get("TP",0)}/{row.get("TP",0)+row.get("FN",0)}'
    table(d,'Таблица П4. Обнаруженные положительные такты / все положительные такты',
          ['Период', 'W-Q2, A', 'W-Q3, A', 'W-Q2, B', 'W-Q3, B'],[6.1,2.6,2.6,2.6,2.7], [
              (label, *(hit(mode,c,key) for c in 'AB' for mode in ('q2','q3')))
              for key,label in [('ordinary','До отключения'),('silence','Отключение'),('restored','После восстановления'),('available','До и после суммарно')]
          ])
    a,b = (matrix[f'q3/{c}/available'] for c in 'AB')
    p(f'Протокол требует полноту не менее 90 % по каждому ресурсу до и после отключения в совокупности. Получено {rate(a["TP"],a["TP"]+a["FN"])} % для A и {rate(b["TP"],b["TP"]+b["FN"])} % для B. Поэтому совокупный критерий серии не выполнен.')
    supp = {c:sum(basis[f'q3/{c}/all'].get(k,0) for k in ['observed_three','observed_other_or_empty']) for c in 'AB'}
    p(f'На свежем снимке с установленным состоянием основаны {supp["A"]}/{n} ответов W-Q3 по A и {supp["B"]}/{n} по B. Устаревший снимок дал по {basis["q3/A/all"]["stale_snapshot"]} резервных нулей. После восстановления начало уже выполняемой заявки осталось неразрешимым на {counts["unresolved","A"]} тактах A и {counts["unresolved","B"]} тактах B. Во всех этих тактах эталон подтвердил выполнение трёхстраничной заявки ({counts["affected_requests","A"]} заявок A и {counts["affected_requests","B"]} заявок B).')
    table(d,'Таблица П5. Время от назначенного такта до отдельного процесса-получателя',
          ['Вариант', 'Получено', 'Медиана, мс', 'p95, мс', 'Максимум, мс', 'Позже 15 мс'],
          [2.3,2.5,3.3,2.6,3.1,2.8], [(m.upper().replace('Q','W-Q'), v['n'], ms(v['median_ns']), ms(v['p95_ns']), ms(v['max_ns']),v['late_over_15ms'])
                                    for m,v in sorted(times.items())])
    p('Получатель работал в отдельном процессе на том же узле. У каждого варианта два ответа превысили период сетки. Вывод ограничен наблюдавшимися штатными операциями и сроком локальной доставки. Для оценки состояния атаки нужны независимые метки контекста и другая проверочная серия.')
    d.add_heading('Данные для проверки',2)
    p('Каталог эксперимента Lab02 — workflow_queue_lineage. В registration.json зафиксированы версии до сбора. В measured/ сохранены записи групп и result.json. Проверка всех решений W-Q3 и матриц по исходным записям запускается из каталога Lab02.')
    cmd = p().add_run('python -B workflow_queue_lineage/independent_check.py')
    cmd.font.name, cmd.font.size = 'Consolas', Pt(9.5)
    return d


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    document = build()
    data = BytesIO()
    document.save(data)
    with args.output.open('xb') as path, ZipFile(data) as src, ZipFile(path, 'w') as dst:
        for name in src.namelist():
            info = ZipInfo(name, date_time=(2026, 12, 12, 0, 0, 0))
            info.compress_type = ZIP_DEFLATED
            dst.writestr(info, src.read(name))
