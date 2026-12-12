"""Prepare new, versioned article and appendix copies from the previous DOCX and checked measurements."""
from argparse import ArgumentParser
from datetime import datetime, timezone
import gzip
import importlib.util
import json
from pathlib import Path

from docx import Document


HERE = Path(__file__).resolve().parent
LAB = HERE.parent / 'experiments/article2-attack-state-lab-v02'
spec = importlib.util.spec_from_file_location('article2_v031', HERE/'article2_v0.31_build.py')
previous = importlib.util.module_from_spec(spec)
spec.loader.exec_module(previous)


def read(path):
    return json.loads((LAB/path).read_bytes())


def find(d, start):
    (p,) = [p for p in d.paragraphs if p.text.startswith(start)]
    return p


def publish_version(d):
    stories = [d, d.sections[0].header, d.sections[0].footer]
    for story in stories:
        for p in story.paragraphs:
            for run in p.runs:
                updated = run.text.replace('v0.31', 'v0.32').replace('v1.0','v1.1')
                if updated != run.text:
                    run.text = updated
    d.core_properties.version = '0.32'


def compact_model(d, result):
    t = d.tables[3]
    vals = [str(result['original_test'][c]['confusion']['TP']) for c in ('A','B')]
    pair = t.add_row()
    for cell, label in zip(pair.cells, ['Только свежесть и число заявок с исходной глубиной 3', *vals], strict=True):
        cell.text = label
        pr = cell.paragraphs[0]
        pr.style = t.rows[-2].cells[0].paragraphs[0].style
        pr.runs[0].font.size = previous.Pt(10.5)
        pr.paragraph_format.space_before = pr.paragraph_format.space_after = previous.Pt(3)
        pr.paragraph_format.line_spacing = 1
    p = find(d, 'После удаления всех исходных глубин')
    p.add_run(' Два признака воспроизвели все 7200 двоичных решений полной модели. '
              'В дополнительном расчёте исходная нормировка, оптимизация и выбор температуры и порога повторены. '
              'Для обоих кодов выбраны T = 0,75 на CALIBRATION и порог 0,50 на POLICY.')


def update_main(d, minimal):
    find(d,'Iₖ — индексы известных меток').add_run(
        ' При записи через сумму потерь со штрафом (λ/2)‖βₖ‖² величина λ равна 0,002nₖ, '
        'то есть 7,2 при 3600 известных обучающих метках каждого кода.')
    find(d,'Все 7200 двоичных решений W-Q4-L').add_run(
        ' В предыдущем опыте по агрегированной очереди W-Q2 ложно отметил 12/12 отрицательных сеансов '
        'каждого кода. Идентификатор заявки в W-Q3 позволил различать параллельные операции. Добавление '
        'измеренной исходной глубины в W-Q4 сократило число пропущенных активных тактов после восстановления '
        'связи с 46 до 0 для каталога и с 62 до 5 для файла. Состав и знаменатели этих опытов приведены в приложении.')
    compact_model(d, minimal)
    find(d,'В диагностический адаптер метода выбора мутации').add_run(
        ' В архиве варианты «только контекст» и «контекст плюс работа» дали полное множество на всех '
        '3600 тактах. Эталонных точек фазы было ноль. Следующая серия должна заранее определить независимую '
        'разметку, допустимое запаздывание и цену ошибочного действия для сравнения обоих вариантов с '
        'известной фазой.')
    find(d,'Обязательная двоичная выдача запускается').add_run(
        ' Пропажу и изменение подтверждённой квитанции у продолжающейся заявки обрабатывает общий '
        'диагностический слой. Он сохраняет ответ модели и помечает привязанное к этой заявке '
        'свидетельство для q₃ и q₅ как недостаточное. Условия и проверенные случаи приведены в приложении.')
    find(d,'В повторе с высокочастотными часами').add_run(
        ' В отдельной заранее зарегистрированной серии на 48 сеансах служба продолжала работать, '
        'а передача телеметрии приостанавливалась либо программный датчик удалялся и создавался заново. '
        'При паузе доставки получатель до возврата клиента распознал все 16 продолжавшихся после '
        'разрыва вызовов каждого кода обоими методами. При замене датчика правило распознало 0/16 '
        'по обоим кодам, модель — 0/16 по A и 1/16 по B. Ни одна целиком скрытая операция в этой '
        'серии не была обнаружена. Подробные знаменатели приведены в таблице Ж.1 приложения.')
    abstract = find(d,'Abstract.')
    abstract.runs[-1].text = (
        'We estimate directory and file operations from service queue snapshots. A separate set-valued rule '
        'links current work to possible attack phases using independent security context. Call entry and return '
        'intervals from a separate process supply ground truth for work. Two logistic models were trained, '
        'calibrated and thresholded on separate chronological cohorts in EVE-NG. On 24 held-out Linux '
        'sessions they detected 512 of 515 directory ticks and 535 of 542 file ticks outside a telemetry '
        'blackout. Over the whole test these counts were 512 of 643 and 535 of 661. All 7,200 binary '
        'decisions agreed with a deterministic rule. In two Windows transfer cohorts the model raised file '
        'alarms in 2 of 72 and 1 of 72 wholly negative sessions, respectively. In a separate preregistered '
        '48-session experiment, both methods detected all 16 directory and 16 file calls spanning recovery '
        'when transport was paused. After sensor replacement the model detected zero directory calls and one '
        'file call before return. No independently verified attack phases were available. The effect of '
        'phase estimation on defensive decisions remains an open empirical question.')
    find(d,'Эксперимент устанавливает три результата.').add_run(
        ' При применении правила и модели в этих условиях решающим измерением стало происхождение заявки. '
        'Для других сервисов с неполной историей поступления нужны собственные измерения.')


def first_block(folder):
    stamps = []
    for path in (LAB/folder).glob('g*.json.gz'):
        with gzip.open(path,'rt',encoding='utf-8') as file:
            row = json.load(file)
        key = 'bracket_utc_ns' if 'bracket_utc_ns' in row else 'utc_bracket_ns'
        stamps.append(row[key][0])
    return datetime.fromtimestamp(min(stamps)/1e9, timezone.utc).strftime('%H:%M:%S')


def when(record, field):
    return datetime.fromisoformat(read(record)[field]).astimezone(timezone.utc).strftime('%H:%M:%S')


def update_appendix(d, minimal):
    p = find(d,'W5 использовал признаки файловых дескрипторов')
    p.text = ('W5 наблюдал файлы через дескрипторы. W-Q1 и W-Q2 использовали показатели очереди. '
              'На агрегированной очереди пара фоновых заявок на две и одну страницу похожа на одну заявку '
              'на три страницы. Уведомления при изменении очереди исправили проверенные пограничные такты '
              'при доступной связи. По каждому ресурсу все 12 полностью отрицательных сеансов всё равно получили '
              'хотя бы одну ошибочную единицу. W-Q3 отслеживал появление и остаток отдельной заявки. При '
              'разрыве канала начало могло выпасть из истории. W-Q4 сохранил квитанцию приёма в сервисе. '
              'На тех же тактах после восстановления идентификатор без квитанции давал 147/193 и 141/203 '
              'обнаружений; добавление квитанции дало 193/193 и 198/203 соответственно. При удалении '
              'прикреплённых квитанций воспроизвелись все 3600 пар двоичных решений W-Q3.')
    previous.section(d,'Е. Проверка двух признаков и момента фиксации')
    previous.para(d, 'Для предложенной в рецензии двухпризнаковой модели оставили свежесть снимка '
                  'и число заявок с исходной глубиной три. Штатный оптимизатор Ньютона применён повторно '
                  'к известным меткам TRAIN. Температуру и порог выбрали на двух следующих частях. '
                  'Рецензент оптимизировал ту же среднюю потерю с квадратичным штрафом методом BFGS. '
                  'Опубликованные им температуры, пороги и целочисленные результаты на исходном TEST совпали.')
    rows = []
    for c in ('A','B'):
        r = minimal['original_test'][c]
        cm, h = r['confusion'], minimal['heads'][c]
        rows.append([c, previous.decimal(h['temperature'],2), previous.decimal(h['threshold'],2),
                     *[cm[k] for k in ('TP','FN','FP','TN')], previous.decimal(r['log_loss'],6)])
    previous.table(d,'Таблица Е.1 — Два признака, исходный Linux TEST',
                   ['Код','T','Порог','TP','FN','FP','TN','Log loss'], rows,[1.3,1.3,1.9,1.7,1.7,1.7,2.1,4.8])
    previous.para(d,'Сокращённая модель дала те же двоичные результаты, что и правило W-Q4 и полная модель '
                  'W-Q4-L, на 3600 тактах каждого кода. При воспроизведении на архиве Windows она совпала с '
                  'правилом на 14 592 двоичных точках в каждой серии. В результате в 72 полностью отрицательных '
                  'сеансах каждого кода в каждой серии получено 0 тревог. У полной модели в тех же сеансах B '
                  'было 2 и 1 тревога соответственно. Сравнение проведено после открытия всех результатов.')
    q = 'workflow_queue_admission_fit/'
    w = 'workflow_queue_transfer_review/'
    entries = [
        ['Исходный TEST',when(q+'test-registration.json','test_registration_utc'),first_block(q+'measured/TEST'),'16:12:03','a62bea8'],
        ['Первый перенос',when(w+'registration.json','registered_utc'),first_block(w+'measured'),'17:36:29','6f50d48'],
        ['Повтор QPC',when(w+'qpc-capture-registration.json','registered_utc'),first_block(w+'measured_qpc'),'17:40:33','b675b4e'],
    ]
    previous.table(d,'Таблица Е.2 — Порядок регистрации и сбора 12 декабря 2026 г., время UTC',
                   ['Серия','Реестр','Первый блок','Коммит','Версия Git'],entries,[4,3.2,3.2,3.1,3])
    previous.para(d,'Во всех трёх сериях внутренняя запись с хешами предшествует первому блоку по часам '
                  'стенда. Отметка автора коммита, включившего регистрацию, позже начала сбора. '
                  'По этим записям нельзя независимо установить публикацию до первого блока. '
                  'В опыте с перезапуском наблюдателя регистрацию опубликовали до первого компонента (раздел Ж).')
    receipt = read('workflow_phase_review/receipt_result.json')['original_archive']
    all_ticks = 2*sum(s['paired_ticks'] for s in receipt.values())
    verified = sum(s['request_instances_at_scheduled_ticks'][c]['verified'] for s in receipt.values() for c in ('A','B'))
    previous.para(d, f'По четырём исходным частям Linux признак «нет подтверждения исходной глубины» '
                  f'не принимал единичное значение ни разу на {all_ticks} оценках «код × такт». На свежих '
                  f'снимках проверены {verified} присутствий заявок на тактах. Все они имели подтверждённую '
                  'квитанцию. Поэтому по этим архивам нельзя судить о реакции на исчезновение квитанции '
                  'у продолжающейся заявки.')
    previous.para(d,'При программной проверке пропажи ранее подтверждённой квитанции правило W-Q4 '
                  'сохранило точку 1, W-Q4-L выдал 0. При замене исходной глубины с двух на три в '
                  'той же заявке W-Q4 выдал 0, W-Q4-L — 1. В обоих случаях общий диагностический '
                  'слой указал недостаток свидетельств для данной заявки. При возвращении исходной '
                  'квитанции после пропажи подтверждение возобновляется. После противоречия неопределённость '
                  'сохраняется до исчезновения заявки из свежей полной переписи.')
    restart_appendix(d)


def restart_appendix(d):
    results = read('workflow_queue_sensor_restart/measured/result.json')
    if results['publication_commit'] != '4c45a143156ec5a785dcadc616f30fd22ce7fb67':
        raise ValueError('unexpected registration for the sensor replacement experiment')
    previous.section(d,'Ж. Пауза доставки и перезапуск датчика')
    previous.para(d,'В опыте сравнивали два способа прервать наблюдение при непрерывной работе '
                  'файловой службы. При паузе доставки наблюдатель продолжал фиксировать появление '
                  'заявок и сохранял их исходную глубину. При перезапуске экземпляр наблюдателя '
                  'удаляли вместе со словарём квитанций. Новый экземпляр видел текущую очередь и '
                  'мог регистрировать новые поступления. Его первая перепись не восстанавливала '
                  'начальную глубину уже начатой заявки. Операционная система и файловая служба '
                  'продолжали работу.')
    previous.para(d,'Хеши кода и протокол опубликованы в коммите 4c45a14, его получение '
                  'зафиксировано запуском GitHub Actions 49008876501. Первый блок начался в '
                  '18:16:42 UTC после подтверждения публикации. В каждом из двух профилей использованы '
                  'одинаковые расписания для каждой пары режимов, отдельные сеансы и измеренные времена '
                  'операций. По 12 сеансов на режим и профиль, из них восемь с целевыми вызовами и четыре '
                  'полностью отрицательных. Всего 48 сеансов и 1216 клиентских вызовов.')
    rows = []
    for profile, milliseconds in enumerate(('240 мс','345 мс')):
        for key,label in (('delivery_pause','Пауза'),('sensor_restart','Новый датчик')):
            base = f'{profile}/{key}'
            def at_return(estimator, code):
                row = results['episodes'][f'{base}/{estimator}/{code}/cross']
                return f"{row['detected_before_return']}/{row['calls']}"
            cols = [at_return(m,c) for m in ('fit','rule') for c in ('A','B')]
            gaps = results['missing_receipt_items'][base]
            rows.append([milliseconds,label, *cols, str(gaps)])
    previous.table(d,'Таблица Ж.1 — Обнаружение до возврата клиента для вызовов, начавшихся в разрыве и продолжившихся после него',
                   ['Разрыв','Режим','Модель A','Модель B','Правило A','Правило B','Записей без квитанции'],
                   rows,[2,3.55,2,2,2.1,2.1,2.75])
    previous.para(d,'Последняя колонка считает очередные появления наблюдаемых заявок в принятых снимках. '
                  'Одну заявку можно увидеть несколько раз. Во всех четырёх ячейках и по каждому коду '
                  'обе версии дали 0/8 для полностью скрытых вызовов и по 8/8 для обычных и начатых после '
                  'восстановления. Фоновые заявки поступали по двум каналам на ресурс в первом профиле '
                  'и по трём во втором. Паузы охватывали интервалы (330, 570] и (435, 780] мс.')
    previous.para(d,'На всех активных тактах после восстановления, включая новые вызовы, модель '
                  'при паузе доставки обнаружила 179/181 тактов для каждого кода. При замене датчика '
                  'соответствующие доли составили 96/181 для A и 97/180 для B. Единственная обнаруженная '
                  'моделью операция B, пересекавшая замену датчика, относится к такту 645 мс сеанса g15. '
                  'При отсутствии квитанции данной заявки вероятность составила 0,76674. Эталон клиента '
                  'подтверждает наличие работы в этот момент. Её исходная глубина оставалась неизвестной датчику.')
    previous.para(d,'Отдельный процесс получил от каждого метода все 3648 пар. По измерениям QPC '
                  'срок 15 мс пропустили 161 сообщение модели и 159 сообщений правила. Каждый из четырёх полностью '
                  'отрицательных сеансов в каждой ячейке прошёл без ложной тревоги по каждому коду. '
                  'Такой размер ячейки недостаточен для вывода о верхней границе 5 %.')
    p = previous.para(d,'Данные и расчёты: workflow_queue_sensor_restart/measured/; '
                     'workflow_phase_review/context_controls_v1.json; workflow_phase_review/receipt_result.json; '
                     'workflow_queue_model_review/minimal_v1.json.')
    p.alignment = previous.WD_ALIGN_PARAGRAPH.LEFT
    p.runs[0].font.size = previous.Pt(10)


def build(output):
    output.mkdir(exist_ok=True, parents=True)
    minimal = read('workflow_queue_model_review/minimal_v1.json')
    if minimal['retained_features'] != ['fresh','initial_3']:
        raise ValueError('unexpected feature profile')
    for appendix in (False,True):
        old = 'article2.v0.31' + ('_lab02_appendix.v1.0' if appendix else '') + '.docx'
        new = 'article2.v0.32' + ('_lab02_appendix.v1.1' if appendix else '') + '.docx'
        d = Document(HERE/old)
        publish_version(d)
        if appendix:
            update_appendix(d, minimal)
        else:
            update_main(d, minimal)
        d.save(output/new)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=HERE)
    build(parser.parse_args().output_dir)
