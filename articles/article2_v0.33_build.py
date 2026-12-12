"""Extend the v0.32 manuscripts with measured bounds on the W-to-Q interpretation."""
from argparse import ArgumentParser
from io import BytesIO
import importlib.util
import json
from pathlib import Path

from docx import Document
from docx.shared import Cm
from matplotlib.patches import FancyBboxPatch


HERE = Path(__file__).resolve().parent
LAB = HERE.parent / 'experiments/article2-attack-state-lab-v02'
PHASE = LAB / 'workflow_phase_review'
spec = importlib.util.spec_from_file_location('article2_v031', HERE/'article2_v0.31_build.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def read(name):
    return json.loads((PHASE/name).read_bytes())


def paragraph(d, prefix):
    selected, = (p for p in d.paragraphs if p.text.startswith(prefix))
    return selected


def version(d):
    for story in (d, d.sections[0].header, d.sections[0].footer):
        for p in story.paragraphs:
            for run in p.runs:
                updated = run.text.replace('v0.32','v0.33').replace('v1.1','v1.2')
                if updated != run.text:
                    run.text = updated
    d.core_properties.version = '0.33'


def replace_diagram(d):
    """Keep provenance and work scores as two separate outputs of the queue monitor."""
    fig, ax = base.plt.subplots(figsize=(8.9,3.8))
    ax.set(xlim=(0,1), ylim=(0,1))
    ax.axis('off')
    def box(x, y, w, h, label, fill):
        ax.add_patch(FancyBboxPatch((x,y), w,h, boxstyle='round,pad=0.005,rounding_size=0.016',
                                    facecolor=fill, edgecolor='#2a434e', lw=1.1))
        ax.text(x+w/2, y+h/2, label, ha='center', va='center', fontsize=10)
    def arrow(a,b):
        ax.annotate('', xy=b, xytext=a, arrowprops={'arrowstyle':'->','lw':1.25,'color':'#284650'})
    blue, sand = '#e4eef0', '#f2f0e2'
    box(.02,.58,.23,.22,'Снимки очереди\nи квитанции заявок',blue)
    box(.35,.76,.29,.19,'Регрессии по каталогу\nи файлу',blue)
    box(.74,.76,.24,.19,'Оценки работы W\nи вероятности',blue)
    box(.35,.43,.29,.19,'Состояние и токен\nконкретной заявки',blue)
    box(.02,.09,.23,.21,'Доступный контекст\nзадачи и ресурса',sand)
    box(.35,.10,.29,.18,'Правило\nсовместимости R',sand)
    box(.74,.10,.24,.18,'Множество\nдопустимых фаз Q',sand)
    for a,b in [((.25,.72),(.35,.84)),((.64,.855),(.74,.855)),((.25,.65),(.35,.53)),
                ((.495,.43),(.495,.28)),((.25,.195),(.35,.195)),((.64,.19),(.74,.19))]:
        arrow(a,b)
    fig.subplots_adjust(0,0,1,1)
    buf = BytesIO()
    fig.savefig(buf,format='png',dpi=215,bbox_inches='tight',pad_inches=.05)
    base.plt.close(fig)
    buf.seek(0)
    image_paragraph, = (p for p in d.paragraphs if p._p.xpath('.//w:drawing'))
    image_paragraph.clear().add_run().add_picture(buf,width=Cm(16))
    paragraph(d,'Рисунок 1 —').text = ('Рисунок 1 — Расчёт численной оценки работы W и множества фаз Q. '
        'Стрелки показывают, какие сведения читает каждая процедура.')


def update_main(d, overlap, audit, control):
    replace_diagram(d)
    paragraphs = d.paragraphs
    for current, following in zip(paragraphs, paragraphs[1:]):
        if not current.text.strip() and current._p.xpath('.//w:br[@w:type="page"]') and following.style.name.startswith('Heading'):
            following.paragraph_format.page_break_before = True
            current._p.getparent().remove(current._p)
    paragraph(d,'Для одного действия задан словарь').text = (
        'Для одной задачи задан словарь Q={q₀,…,q₅}. Переменная w задаёт возможную пару состояний работы из (6). '
        'Свидетельство Eₜ содержит время последнего доступного снимка, статус наблюдения каждого кода и идентификаторы '
        'подтверждённых в снимке заявок A и B. Переменная ξ описывает доверенные сообщения о назначении работы '
        'той же сущности, сеанса, эпохи и ресурса, полученные строго до t. Значение R(q,w,ξ,Eₜ) равно единице, '
        'если правила таблицы 2 допускают объяснение q. Численные ответы регрессий передаются потребителю отдельно.')
    eq, = (t for p in d.paragraphs for t in p._p.xpath('.//m:t') if t.text and 'R(q,w,ξ)' in t.text)
    eq.text = eq.text.replace('R(q,w,ξ)', 'R(q,w,ξ,Eₜ)')
    paragraph(d,'Для выделения одной фазы требуются').text = (
        'Противоречащие друг другу подтверждения штатной и инцидентной задачи дают все шесть фаз с пометкой '
        'конфликта. Для применения последних четырёх строк таблицы 2 требуется подтверждённая связь задачи с '
        'инцидентом и свидетельство полноты перечня его возможных механизмов. В результат включают все '
        'засвидетельствованные механизмы. Для q₃ и q₅ дополнительно сверяют идентификатор заявки A или B '
        'и попадание времени снимка в интервал её свидетельства. При отсутствии такого соответствия хотя бы '
        'для одного из заявленных механизмов сохраняют q₁–q₅. Отсутствие токена нельзя восполнить высокой '
        'вероятностью работы с тем же ресурсом.')
    ru = paragraph(d,'Аннотация.').runs[-1]
    ru.text = ('Для выбора защитного действия нужно знать, какая работа выполняется в сеансе и что известно '
        'о её назначении. По снимкам очереди две логистические регрессии оценивают обход каталога и чтение файла. '
        'Отдельное правило связывает подтверждённую заявку с доступным свидетельством о задаче. В четырёх '
        'хронологических выборках EVE-NG было по 24 сеанса. На независимой проверке доставлены в срок 3600/3600 '
        'пар оценок. Вне разрыва связи обнаружены 512 из 515 активных тактов каталога и 535 из 542 тактов файла, '
        'за весь опыт — 512 из 643 и 535 из 661. Все 7200 двоичных ответов совпали с правилом по начальной '
        'глубине заявки. После замены датчика на Windows до возврата клиента обнаружены 0 из 16 продолжавшихся '
        'обходов каталога и 1 из 16 чтений файла. В отдельной серии из 12 заранее разрешённых задач штатное '
        'состояние q₀ стало единственным на 120 из 180 тактов открытого вызова. На остальных 60 тактах '
        'разрешение ещё не поступило. Для оценки точности фаз инцидента необходима независимая разметка тех же задач.')
    if not paragraph(d, 'Аннотация.').text.startswith('Аннотация. '):
        raise ValueError('abstract heading changed')
    active = sum(control['counts']['registered/'+s]['during_known_call'] for s in ('before','effective','expired'))
    effective = control['counts']['registered/effective']
    first = control['counts']['registered/session']['first_active_q0_received_before_return']
    paragraph(d,'Материалы для воспроизведения').insert_paragraph_before(
        f'В отдельной зарегистрированной серии на Windows владелец заранее разрешил {control["calls"]} конкретных '
        f'задач чтения. За всё время открытых вызовов единственным ответом стало q₀ на '
        f'{effective["during_call_singleton_q0"]} из {active} тактов. На остальных 60 тактах работа уже наблюдалась, '
        'но разрешение ещё не поступило. Без разрешения и с разрешением на чужой ресурс на тех же тактах '
        f'сохранялись все шесть фаз. Во всех {first} сеансах q₀ доставлено до возврата вызова. '
        'Штатность задачи задавал владелец опыта. Подробные знаменатели приведены в приложении К.')
    old = paragraph(d,'Эксперимент устанавливает три результата.')
    old.text = (
        'Клиентские журналы позволяют установить время выполняемой операции независимо от состояния датчика. '
        'Сохранённая начальная глубина заявки объясняет основную часть обнаружений. При её утрате '
        'правильная двоичная оценка сама по себе не подтверждает происхождение заявки. На исходном TEST '
        f'шесть подмен выходов регрессий на {audit["observed_ticks"]} одних и тех же тактах сохранили все '
        'множества Q. В контрольных примерах с однозначным q₃ или q₅ только замена токена свидетельства '
        'расширила множество до q₁–q₅. Для исследования фаз требуется независимо установить контекст и '
        'истинную фазу именно тех задач, для которых выпускался прогноз.')
    paragraph(d,'Для идентификации фазы атаки').add_run(
        f' Проверены {overlap["W_archives"]} архивов работы ({overlap["distinct_W_SIDs"]} сеансов) '
        'и 17 ноябрьских файлов разметки. Ни один размеченный сеанс не совпал с наблюдавшимся в декабре.')
    abstract = paragraph(d,'Abstract.').runs[-1]
    abstract.text = abstract.text.replace('A separate set-valued rule links current work to possible attack phases using independent security context.',
        'A separate rule combines verified request identity with task-specific security evidence to produce a set of possible phases. '
        'Work probabilities are reported separately.').replace('No independently verified attack phases were available.',
        'In a separate 12-session benign control, q0 was the sole output on 120 of 180 ticks inside open calls. '
        'The study contains no independently adjudicated incident phases for these sessions.')


def update_appendix(d, overlap, audit, support):
    base.section(d, 'З. Связь между операцией и оценкой фазы')
    base.para(d, 'В каждом из шести дополнительных расчётов использовались исходные 24 сеанса Linux TEST. '
        'Признаки, привязки и доступные свидетельства оставались одинаковыми. Для проверки влияния '
        'численного выхода задавали четыре комбинации двоичных ответов A и B и два дополнительных уровня '
        'уверенности. Для каждого варианта зануляли веса тестовой копии модели и задавали свободные члены. '
        'Все шесть сравнений относятся к одним и тем же 24 сеансам.')
    cf = audit['counterfactuals']
    if any(v['phase_sets_changed'] or v['phase_reasons_changed'] for v in cf.values()):
        raise ValueError('phase relation changed from published interpretation')
    base.table(d, 'Таблица З.1 — Изменение выходов W и Q при том же наблюдении',
               ['Точка A, B','Изменилось битов W из 7200','Изменилось вероятностей из 7200','Изменилось множеств Q из 3600'],
               [[k,str(cf[k]['binary_values_changed']),str(cf[k]['probabilities_changed_over_1e-12']),
                 str(cf[k]['phase_sets_changed'])] for k in ('00','01','10','11')], [2.4,4.7,4.8,4.6])
    base.para(d, 'В двух дополнительных расчётах меняли уверенность при точках 01 и 10. Множества Q '
        'также сохранились. На исходных записях все множества содержали шесть фаз. Отдельные программные '
        'примеры с достаточным контекстом приводили к q₃ и q₅. Подмена выходов модели сохранила эти ответы, '
        'а указание чужой заявки при той же вероятности возвращало пять допустимых фаз инцидента.')
    rows = []
    for arm, label in [('delivery_pause','Приостановка передачи'),('sensor_restart','Замена датчика')]:
        values = [support['by_arm_code_period'][f'{arm}/{c}/cross'] for c in ('A','B')]
        if any(v['unique_supported_calls_lower'] != v['possible_supported_calls_upper'] for v in values):
            raise ValueError('ambiguous calls require explicit bounds')
        rows.append([label, *[f"{v['learned_positive_before_return_calls']}/{v['calls']}" for v in values],
                     *[f"{v['unique_supported_calls_lower']}/{v['calls']}" for v in values]])
    base.table(d,'Таблица З.2 — Работа, продолжавшаяся после разрыва. Единица учёта — вызов клиента',
               ['Сбой','W=1, A','W=1, B','Свой токен, A','Свой токен, B'], rows,[4.7,2.4,2.4,3.4,3.6])
    base.para(d, 'В 48 сеансах Windows проверены 256 целевых вызовов. Привязка клиента к заявке проверена '
        'по сеансу, ресурсу, исходной глубине и совместимому интервалу жизни. При нескольких кандидатах '
        'подтверждение нельзя относить к конкретному вызову. При подсчёте использованы лишь такты, '
        'на которых историческое сообщение W было получено до возврата клиента. Время выпуска нового '
        'диагностического результата в этой серии отдельно не регистрировалось.')
    base.section(d, 'И. Происхождение эталона и область экспериментальной проверки')
    base.para(d, f'Проверены контрольные суммы {overlap["W_archives"]} декабрьских архивов, содержащих '
        f'{overlap["distinct_W_SIDs"]} различных сеансов. В таблице приведены соответствующие сводки '
        'по ноябрьским файлам, в которых были размечены входы в фазы. Исходные приватные файлы проверены '
        'локально. В репозитории опубликованы агрегаты и контрольные суммы.')
    sources = overlap['prior_phase_sources']
    base.table(d,'Таблица И.1 — Возможность связать размеченный сеанс с декабрьской записью работы',
               ['Серия','Файлы разметки','Сеансы с меткой','Входы в фазу','Совпало сеансов'],
               [[k,str(v['normalized_files']),str(v['sid_with_known_entry']),str(v['entries']),
                 str(v['known_sid_uuid_normalized_matches'])] for k,v in sorted(sources.items())],
               [3.1,3.7,3.3,3,3.4])
    base.para(d,'Проверены буквальное равенство идентификаторов и представление UUID с приведением регистра '
        'и дефисов. Временные горизонты серий также различаются. Сводки по сериям не задают число '
        'независимых инцидентов. Историческая метка достигнутой стадии имеет другую семантику по отношению '
        'к нескольким параллельным задачам в одном сеансе.')
    base.para(d,'Новый формат проверки читает значения фазы, области и интервала непосредственно из '
        'первичного акта с проверенной контрольной суммой. Подтверждение отдельного момента начала '
        'требует такого момента в самом акте. Удостоверение источника и независимость эксперта обеспечивает '
        'держатель данных. Два варианта прогноза должны быть сохранены до раскрытия этого эталона.')


def describe_benign_control(d, control, audit):
    base.section(d, 'К. Передача разрешения при выполнении штатной задачи')
    counts = control['counts']
    base.para(d, 'На локальной файловой службе Windows выполнено по одному вызову в 12 новых сеансах. '
        'В шести вызовах служба трижды перечисляла каталог, в шести читала по три фрагмента файла. '
        'Клиент проверял полученное содержимое и записывал границы вызова. Владелец заранее задал ресурс, '
        'уникальную заявку и интервал разрешения. Это задаёт штатный контекст эксперимента. Независимый '
        'клиентский журнал проверяет исполнение операции.')
    base.para(d,'Каждый из трёх наблюдателей видел одни и те же предъявленные заявки и снимки очереди. '
        'Первому передавали разрешение на текущую задачу, второму не предъявляли разрешения, третьему указывали '
        'другую область ресурса. Разрешение поступало после начала вызова. Каждый наблюдатель формировал '
        '24 сообщения на сеанс с шагом 15 мс. Отдельный процесс записал моменты получения всех 864 сообщений.')
    rows = []
    for arm, name in [('registered','Свой ресурс'),('unavailable','Без разрешения'),('wrong_scope','Чужой ресурс')]:
        r = [counts[f'{arm}/{s}'] for s in ('before','effective','expired')]
        rows.append([name, f'{sum(x["singleton_q0"] for x in r)}/{control["ticks_per_arm"]}',
            f'{sum(x["during_call_singleton_q0"] for x in r)}/{sum(x["during_known_call"] for x in r)}',
            f'{r[1]["during_call_singleton_q0"]}/{r[1]["during_known_call"]}',
            f'{counts[arm+"/session"]["first_active_q0_received_before_return"]}/{control["sessions"]}'])
    base.table(d, 'Таблица К.1 — Единственное состояние q₀ при разных сведениях о том же вызове',
        ['Сведения', 'Все такты', 'Такты открытого вызова', 'Вызов открыт и разрешение доступно¹',
         'Сеансы с получением q₀ до возврата'], rows, [3,2.7,3.3,4,3.5])
    base.para(d,'¹ Во втором и третьем вариантах использованы те же моменты отсечения, что и в первом. '
        'До поступления разрешения оставались совместимыми шесть фаз на 60 из 60 тактов открытого вызова '
        'даже при положительном W. После возврата 12 тактов ещё попадали в срок действия разрешения. '
        'На них наблюдатель выдал q₀ при завершившейся операции.')
    delay = control['first_active_q0_received_delay_from_witness_ingress_ns']['registered']
    def milliseconds(value):
        return f'{value/1_000_000:.4f}'.replace('.', ',')
    bounds = audit['first_active_q0_before_return']
    lower = bounds['external_receipt_minus_first_snapshot_ingress_after_dispatch_lower_bound']['median_ns']
    paired = audit['work_mask_comparison_all_arms']
    base.para(d, 'От общей зарегистрированной отметки поступления разрешения до внешнего получения первого q₀ '
        f'при открытом вызове медиана составила {milliseconds(delay["median_ns"])} мс, максимум '
        f'{milliseconds(delay["max_ns"])} мс (12 сеансов). Для каждого наблюдателя точный момент приёма находится '
        'между общей отметкой и ближайшим последующим снимком. Эти границы дают интервал '
        f'{milliseconds(lower)}–{milliseconds(delay["median_ns"])} мс для выборочной медианы задержки. '
        'В двух контрольных вариантах q₀ не был получен, поэтому задержка до первого q₀ для них не определена.')
    base.para(d, f'При исключении сведений о работе из фазового вывода множества Q совпали в '
        f'{paired["equal_phase_sets"]} из {paired["full_and_work_masked_comparisons"]} парных сравнений. '
        'Штатность задачи в этой серии устанавливается разрешением. Число сеансов с подтверждённым '
        'инцидентом и число независимо аттестованных фаз инцидента равны нулю.')
    base.para(d,'Регистрация 0918598. Код проверки, 12 архивов и файл measured/result.json находятся '
        'в workflow_phase_benign_control. Команда из каталога Lab02 для повторного подсчёта по архивам '
        '— python -B -m workflow_phase_benign_control.score.')


def build(output):
    output.mkdir(exist_ok=True,parents=True)
    overlap, audit, support = (read(n) for n in ('source_overlap_v1.json','learned_contribution_v1.json','work_support.json'))
    control = json.loads((LAB/'workflow_phase_benign_control/measured/result.json').read_bytes())
    benign_audit = json.loads((LAB/'workflow_phase_benign_control/audit.json').read_bytes())
    for appendix in (False, True):
        suffix_before = '_lab02_appendix.v1.1' if appendix else ''
        suffix_after = '_lab02_appendix.v1.2' if appendix else ''
        d = Document(HERE / f'article2.v0.32{suffix_before}.docx')
        version(d)
        if appendix:
            update_appendix(d,overlap,audit,support)
            describe_benign_control(d,control,benign_audit)
        else:
            update_main(d,overlap,audit,control)
        d.save(output / f'article2.v0.33{suffix_after}.docx')


if __name__ == '__main__':
    parser = ArgumentParser()
    parser.add_argument('--output-dir',type=Path,default=HERE)
    build(parser.parse_args().output_dir)
