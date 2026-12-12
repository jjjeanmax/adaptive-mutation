"""Reproduce the v0.30 manuscript from v0.29 and the completed W-Q4-L cohorts."""
from argparse import ArgumentParser
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
from zipfile import ZipFile
from lxml import etree as ET

HERE=Path(__file__).resolve().parent
LAB=HERE.parent/'experiments/article2-attack-state-lab-v02/workflow_queue_admission_fit'
W='{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
M='{http://schemas.openxmlformats.org/officeDocument/2006/math}'


def load_layout():
    spec=importlib.util.spec_from_file_location('article2_v029_layout',HERE/'article2_v0.29_build.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def verify_inputs():
    reg=LAB/'registration.json'
    for fn,pin in json.loads(reg.read_bytes())['files'].items():
        assert sha(LAB/fn)==pin
    frozen_path=LAB/'frozen.json'
    frozen=json.loads(frozen_path.read_bytes())
    assert frozen['registration_sha256']==sha(reg)
    for split,records in frozen['development_input_sha256'].items():
        for fn,pin in records.items():assert sha(LAB/'measured'/split/fn)==pin
    return frozen


def equation(example):
    p=deepcopy(example)
    obj=p.find(M+'oMath')
    for child in list(obj):obj.remove(child)
    def run(parent,t):
        x=ET.SubElement(ET.SubElement(parent,M+'r'),M+'t')
        x.set('{http://www.w3.org/XML/1998/namespace}space','preserve')
        x.text=t
    def sub(parent,base,index):
        x=ET.SubElement(parent,M+'sSub')
        run(ET.SubElement(x,M+'e'),base)
        run(ET.SubElement(x,M+'sub'),index)
    sub(obj,'p','k');run(obj,'(x) = σ((');sub(obj,'β','k,0');run(obj,' + ∑ⱼ ')
    sub(obj,'β','k,j');run(obj,' (');sub(obj,'x','j');run(obj,' − ');sub(obj,'μ','k,j')
    run(obj,') / ');sub(obj,'s','k,j');run(obj,') / ');sub(obj,'T','k');run(obj,').')
    for v in p.iter(W+'t'):
        if '(9)' in (v.text or ''):v.text=v.text.replace('(9)','(10)')
    return p


def decimal(value, digits=None):
    return (str(value) if digits is None else format(value,f'.{digits}f')).replace('.',',')


def ms(ns):
    return f'{ns/1e6:.6f}'.rstrip('0').rstrip('.').replace('.',',')


def read_test(frozen):
    registration=json.loads((LAB/'test-registration.json').read_bytes())
    for name,pin in registration['files'].items():assert sha(LAB/name)==pin
    report=LAB/'measured/result.json'
    assert sha(report)=='7da6937d9e13c3af52bd6f05a6ffd7af7b15a8ef3f0ccf433771fa741b7842e0'
    data=json.loads(report.read_bytes())
    assert len(data['test_input_sha256'])==12 and data['sessions']==24 and data['paired_scheduled_ticks']==3600
    for name,pin in data['test_input_sha256'].items():assert sha(LAB/'measured/TEST'/name)==pin
    assert data['frozen_sha256']==sha(LAB/'frozen.json') and data['registration_sha256']==frozen['registration_sha256']
    machine=data['paired_correctness']
    to_fit={c:machine[f'{c}/all'].get('fit_only_correct',0) for c in 'AB'}
    to_rule={c:machine[f'{c}/all'].get('rule_only_correct',0) for c in 'AB'}
    equal=not(sum(to_fit.values())+sum(to_rule.values()))
    if equal:
        paired='На каждом такте с известным эталоном W-Q4 и W-Q4-L дали одинаковые двоичные ответы. Полученная на независимых сеансах обученная модель воспроизвела поведение правила. Наблюдавшееся совпадение не доказывает эквивалентность на новой нагрузке.'
        final='На известных тактах теста двоичные решения модели совпали с решениями правила.'
        brief_ru='На всех тактах с известным эталоном двоичные ответы модели и правила совпали.'
        brief_en='The fitted model and the rule agreed on every tick with known ground truth.'
    else:
        paired=f'При парном сравнении только обученная модель дала верный ответ на {to_fit["A"]} тактах A и {to_fit["B"]} тактах B. Только правило дало верный ответ на {to_rule["A"]} тактах A и {to_rule["B"]} тактах B.'
        final=paired
        brief_ru=paired
        brief_en=f'The fitted model alone was correct on {to_fit["A"]} ticks for A and {to_fit["B"]} for B. The rule alone was correct on {to_rule["A"]} and {to_rule["B"]} ticks, respectively.'
    a,b=(data['score_quality_fit'][f'{c}/all'] for c in 'AB')
    scores=f'На всех известных метках TEST средний квадрат ошибки вероятностной оценки (критерий Брайера) составил {decimal(a["Brier"],6)} для A и {decimal(b["Brier"],6)} для B. Средняя логарифмическая потеря равна {decimal(a["log_loss"],6)} и {decimal(b["log_loss"],6)} соответственно. Обе оценки округлены до шести знаков. Вероятности характеризуют частоту работы при нагрузке данной серии.'
    sessions={tuple(k.split('/')):(v['negative_ever_positive'],v['negative']) for k,v in data['whole_session_alarms'].items()}
    if sessions['fit','A']==sessions['fit','B']==(0,12):
        brief_ru+=' По каждому ресурсу ложных отметок не было ни в одном из 12 полностью отрицательных сеансов.'
        brief_en+=' For each resource, none of the 12 wholly negative sessions received a false alert.'
    return {'latency':{m:{'n':v['n'],'p95_ns':v['p95'],'max_ns':v['max'],'late_over_15ms':v['over_15ms']} for m,v in data['delivery_ns'].items()},
            'cm':{tuple(k.split('/')):v for k,v in data['known_truth_confusion'].items()},
            'passed':data['all_operational_criteria_met'],'sessions':sessions,'paired_text':paired,'conclusion':final,
            'abstract_ru':brief_ru,'abstract_en':brief_en,'scores_text':scores}


def populate(doc,layout,frozen,res):
    body=doc.find(W+'body')
    def find(prefix):
        items=[p for p in body.findall(W+'p') if layout.words(p).startswith(prefix)]
        if len(items)!=1:raise ValueError(prefix)
        return items[0]
    anchor=find('Заключение')
    plain=find('Для каждого такта и кода бинарное решение')
    title=find('9.5. Восстановление оценки')
    caption=find('Таблица 16 —')
    sample_table=body.findall(W+'tbl')[-1]
    def add(text,pattern=plain,where=anchor):
        new=deepcopy(pattern);layout.settext(new,text);where.addprevious(new)
    def table(heading,columns,rows,widths):
        add(heading,caption)
        anchor.addprevious(layout.word_table(sample_table,columns,rows,widths))
    def replace(prefix,text):layout.settext(find(prefix),text)
    replace('Рабочая журнальная редакция','Рабочая журнальная редакция v0.30 · 12 декабря 2026 года.')
    add('9.6. Обучение по наблюдаемой начальной глубине заявки',title)
    add('Может ли обученная модель восстановить состояние по тем же измерениям, что и правило W-Q4? Предварительно зарегистрировали W-Q4-L и последовательно собрали четыре части по 12 групп. В каждой группе работали два новых сеанса по 150 тактов. Всего обследованы 96 сеансов на одном Linux-узле. Первые 24 сеанса служили для обучения (TRAIN), следующие 24 — для калибровки (CALIBRATION), ещё 24 — для выбора порогов (POLICY). До начала последних 24 сеансов (TEST) зафиксировали контрольную сумму модели. У этих четырёх частей и предыдущей серии W-Q4 разные идентификаторы сеансов.')
    add('Для каждого ресурса использовали десять признаков. Первый отмечает свежесть полного снимка, второй — присутствие заявки без подтверждённой начальной глубины. Четыре счётчика задают число заявок с остатком 1, 2, 3 и не менее 4 страниц. Ещё четыре описывают те же интервалы начальной глубины, измеренной при поступлении. Каждый счётчик ограничен сверху значением 2. При утрате связи все десять признаков равны нулю. У свежей пустой очереди первый признак равен единице.')
    add('Для каждого кода k обучили отдельную логистическую регрессию. Средние μ и стандартные отклонения s оценивали на известных метках TRAIN. Для постоянного столбца устанавливали s = 1. Минимизировали среднюю логарифмическую потерю со штрафом 0,001 на сумму квадратов коэффициентов без свободного члена. Оба класса имели одинаковый вес на одно наблюдение. После калибровки по температуре вычисляли оценку вероятности по формуле (10).')
    eq=next(p for p in body.findall(W+'p') if p.find(M+'oMath') is not None and '(9)' in layout.words(p))
    anchor.addprevious(equation(eq))
    add('Здесь j нумерует десять признаков, σ — логистическая функция, Tₖ — температура с наименьшей логарифмической потерей на CALIBRATION. Выход равен единице при pₖ(x) ≥ hₖ, включая такты без свежих наблюдений. Порог hₖ выбирали на POLICY по сетке от 0,05 до 1 с шагом 0,05. Максимизировали полноту при условии, что не более 5 % полностью отрицательных сеансов содержат хотя бы одну ложную единицу. При равной полноте сначала минимизировали число ложных тактов.')
    h=frozen['heads']
    registered='выполнен' if res['passed'] else 'не выполнен'
    assert h['A']['temperature']==h['B']['temperature'] and h['A']['threshold']==h['B']['threshold']
    add(f'На TRAIN использованы {h["A"]["train_known_positive"]} положительных и {h["A"]["train_known_negative"]} отрицательных тактов A, {h["B"]["train_known_positive"]} и {h["B"]["train_known_negative"]} тактов B. Для обоих ресурсов T = {decimal(h["A"]["temperature"])}, h = {decimal(h["A"]["threshold"])}. Коэффициенты, свободные члены, средние и масштабы сохранены в workflow_queue_admission_fit/frozen.json.')
    rows=[]
    def found(mode,c,part):
        total=res['cm'][mode,c,part]
        tp,fn=total.get('TP',0),total.get('FN',0)
        return f'{tp}/{tp+fn}'
    for mode,c in [('q4','A'),('fit','A'),('q4','B'),('fit','B')]:
        stat=res['cm'][mode,c,'all']
        ss=res['sessions'][mode,c]
        rows.append(['W-Q4' if mode=='q4' else 'W-Q4-L',c,found(mode,c,'all'),found(mode,c,'available'),
                     stat.get('FP',0),stat.get('unknown',0),f'{ss[0]}/{ss[1]}'])
    table('Таблица 17 — Отложенный TEST. Доли найденных активных тактов и ложных сеансов',
          ['Метод','Код','Все периоды','До и после разрыва','Ложные такты','Эталон ?','Ложные сеансы'],rows,
          [1210,760,1350,1500,1170,1080,1330])
    add('В двух столбцах полноты числитель — найденные активные такты, знаменатель — все эталонно активные такты данного периода. Единица в последнем столбце — целый сеанс, в котором ни разу не выполнялась трёхстраничная заявка данного ресурса. Доля 0/12 относится к испытанным сеансам. Общий предел риска для будущих сеансов по ней не установлен.')
    aa,bb=(res['cm']['fit',c,'silence'] for c in 'AB')
    fitlag=res['latency']['fit']
    qlag=res['latency']['q4']
    add(f'Заранее требовалось для каждого кода получить полноту ≥90 % по объединению периодов до и после разрыва, уложиться в сессионный бюджет 5 % и выдать оба ответа во всех тактах. Критерий {registered}. На тактах отключения канала W-Q4-L пропустил {aa.get("FN",0)} из {aa.get("TP",0)+aa.get("FN",0)} активных тактов A и {bb.get("FN",0)} из {bb.get("TP",0)+bb.get("FN",0)} активных тактов B. Сохранявшиеся пропуски на отключении входят в знаменатель полноты по всему TEST.')
    add(res['paired_text'])
    add(f'Отдельный процесс на том же узле зарегистрировал {fitlag["n"]}/3600 ответов W-Q4-L. Задержка до получения пары составила {ms(fitlag["p95_ns"])} мс по 95-му процентилю, максимум {ms(fitlag["max_ns"])} мс. Позже 15 мс поступило {fitlag["late_over_15ms"]} пар W-Q4-L и {qlag["late_over_15ms"]} пар W-Q4. Эталон подтверждает работу клиентского вызова. Для вывода о состоянии атаки дополнительно требуется независимо установленный контекст.')
    add(res['scores_text'])
    terminal=find('В первой серии с идентификаторами')
    layout.settext(terminal,f'Приборная запись начальной глубины позволила продолжить оценивание после восстановления передачи. На новых TEST-сеансах обученный W-Q4-L обнаружил {found("fit","A","all")} активных тактов A и {found("fit","B","all")} тактов B с учётом отключений. {res["conclusion"]} Полная выдача, доля верных решений и своевременность доставки описывают разные свойства. Перенос в межзонный контур управления и распознавание действий атакующего требуют самостоятельного эксперимента.')
    ru=(f'Аннотация. При изменении инфраструктуры контроллеру защиты важно знать, какая работа ещё продолжается в наблюдаемом сеансе. Рассмотрено обнаружение трёхстраничных обращений к каталогу (A) и файлу (B) на фоне параллельных операций и потери телеметрии. Эталон задавали независимо зарегистрированные интервалы выполнения. Для исходной модели W-Q2 установлена нижняя граница ошибок на отложенных данных при шести фиксированных признаках. Отдельные проспективные серии показали значение идентификатора заявки и фактического измерения её исходной глубины. На этом источнике обучили две логистические регрессии W-Q4-L. В исследовании участвовали 96 новых сеансов одного Linux-узла, по 24 для обучения, калибровки, выбора порога и независимого испытания. На общей сетке TEST выполнено парное сравнение с заранее заданным правилом W-Q4. За периоды до и после разрыва обученная модель обнаружила {found("fit","A","available")} активных тактов A и {found("fit","B","available")} тактов B, за всё испытание — {found("fit","A","all")} и {found("fit","B","all")} соответственно. Доставлены все {fitlag["n"]} пар ответов. {res["abstract_ru"]} Перенос на реальные инциденты требует независимого эталона контекста атаки.')
    replace('Аннотация.',ru)
    en=(f'Abstract. An adaptive defense controller needs to know which work is still in progress within a session. We study three-page directory enumeration (A) and file reading (B) under concurrent requests and telemetry loss. An independent caller supplies execution-interval labels. For the original W-Q2 model, identical inputs yield an empirical lower bound on errors on a held-out set restricted to six features. Separate prospective trials established the contribution of request identity and observed initial depth. We then fitted two logistic models (W-Q4-L) using that source. Ninety-six new sessions on one Linux node were divided chronologically into training, calibration, policy selection and held-out testing, with 24 sessions per split. W-Q4-L was compared with the prespecified W-Q4 rule on the same TEST ticks. Across ordinary and restored periods, the fitted model detected {found("fit","A","available")} active ticks for A and {found("fit","B","available")} for B. Over all periods, including transmission loss, it detected {found("fit","A","all")} and {found("fit","B","all")}, respectively. A separate local process received all {fitlag["n"]} pairs of estimates. {res["abstract_en"]} Inferring an attack phase requires independently corroborated context.')
    replace('Abstract.',en)


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=HERE/'article2.v0.30.docx')
    out=parser.parse_args().output
    source=HERE/'article2.v0.29.docx'
    assert sha(source)=='850ef9ae1d83847df84dfcaf7f35b7b85befcc4994d2c4512340470973b2637d'
    frozen=verify_inputs()
    result=read_test(frozen)
    with ZipFile(source) as z:
        members=z.infolist()
        parts={m.filename:z.read(m) for m in members}
    doc=ET.fromstring(parts['word/document.xml'])
    layout=load_layout()
    populate(doc,layout,frozen,result)
    parts['word/document.xml']=ET.tostring(doc,encoding='UTF-8',xml_declaration=True,standalone=True)
    for name in ['word/header1.xml','word/footer1.xml','docProps/core.xml']:
        parts[name]=parts[name].replace(b'v0.29',b'v0.30')
    with ZipFile(out,'x') as output:
        for member in members:output.writestr(member,parts[member.filename])
    print(out,sha(out))


if __name__=='__main__':
    main()
