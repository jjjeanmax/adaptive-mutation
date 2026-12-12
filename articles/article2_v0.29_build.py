"""Extend the preserved v0.28 article with the two registered per-request trials."""
from argparse import ArgumentParser
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from lxml import etree as ET
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


HERE = Path(__file__).resolve().parent
LAB = HERE.parent / 'experiments/article2-attack-state-lab-v02'
W = '{http://schemas.openxmlformats.org/wordprocessingml/2006/main}'
M = '{http://schemas.openxmlformats.org/officeDocument/2006/math}'
REL = '{http://schemas.openxmlformats.org/officeDocument/2006/relationships}'
XML_SPACE = '{http://www.w3.org/XML/1998/namespace}space'


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def trial(directory):
    folder = LAB / directory
    report=folder/'measured/result.json'
    pins={'workflow_queue_lineage':'f14b5c5d3154f743e7fc33ff620b3aaf635dd5745cbdef58b5e7fc6bab6e3d76',
          'workflow_queue_admission':'22e3516997677547cd25b8e5d2ea3547691ef883f972d35a22c2595bd1d6382c'}
    assert sha(report)==pins[directory]
    result = json.loads(report.read_bytes())
    reg = folder/'registration.json'
    assert sha(reg) == result['registration_sha256']
    for name,pin in json.loads(reg.read_bytes())['files'].items():
        assert sha(folder/name) == pin
    for name,pin in result['input_sha256'].items():
        assert sha(folder/'measured'/name) == pin
    return result


def drawing():
    fig,ax = plt.subplots(figsize=(7.35,2.52))
    fig.subplots_adjust(left=.01, right=.99, top=.99, bottom=.02)
    ax.axis('off')
    ax.set(xlim=(0,12),ylim=(0,4))
    boxes = [
        (.14,2.30,3.54,1.30,'Очередь сеанса\nЗаявка K поступила\nс четырьмя страницами'),
        (4.22,2.30,3.54,1.30,'Источник продолжает работу\nТекущий остаток K равен 3.\nПередача была прервана'),
        (8.3,2.30,3.54,1.30,'Передача восстановлена\nПолучен свежий снимок\nс той же заявкой K'),
        (4.25,.25,3.50,1.23,'W-Q3 видит остаток 3\nНачало пропущено. Выход 0,\nоснование неопределённо'),
        (8.30,.25,3.54,1.23,'W-Q4 сверяет запись K\nПри поступлении было 4.\nВыход 0 обоснован'),
    ]
    for x,y,w,h,t in boxes:
        rect=FancyBboxPatch((x,y),w,h,boxstyle='round,pad=.035,rounding_size=.055',
                            fc='#f1f3f5' if y>2 else 'white',ec='#373c43',lw=1.2)
        ax.add_patch(rect)
        ax.text(x+w/2,y+h/2,t,ha='center',va='center',fontsize=8.5,linespacing=1.35)
    for a,b in [((3.75,2.95),(4.15,2.95)),((7.83,2.95),(8.22,2.95)),
                ((10.08,2.26),(10.08,1.54)),((8.30,2.26),(6.1,1.54))]:
        ax.annotate('',xy=b,xytext=a,arrowprops=dict(arrowstyle='-|>',lw=1.15,
                                                     color='#373c43',shrinkA=0,shrinkB=0))
    ax.text(.16,1.08,'Если исходная глубина равна 3,\nпри том же остатке W-Q4 выдаст 1.\nДо доставки свежего снимка\nоба правила возвращают 0.',ha='left',va='center',fontsize=8.25,linespacing=1.28)
    out=BytesIO()
    fig.savefig(out,format='png',dpi=250)
    plt.close(fig)
    return out.getvalue()


def words(node):
    return ''.join(node.itertext(W+'t'))


def settext(p,text):
    original=p.find(W+'r')
    run=deepcopy(original)
    for child in list(run):
        if child.tag != W+'rPr':run.remove(child)
    for child in list(p):
        if child.tag != W+'pPr':p.remove(child)
    tag=ET.SubElement(run,W+'t')
    tag.set(XML_SPACE,'preserve')
    tag.text=text
    p.append(run)


def word_table(template,labels,rows,widths):
    table=deepcopy(template)
    first,rest=table.findall(W+'tr')[:2]
    for row in table.findall(W+'tr'): table.remove(row)
    grid=table.find(W+'tblGrid')
    for e in list(grid):grid.remove(e)
    for w in widths:ET.SubElement(grid,W+'gridCol').set(W+'w',str(w))
    for i,values in enumerate([labels,*rows]):
        r=deepcopy(first if i==0 else rest)
        cells=r.findall(W+'tc')
        for cell in cells:r.remove(cell)
        for j,(value, w) in enumerate(zip(values,widths,strict=True)):
            c=deepcopy(cells[min(j,len(cells)-1)])
            c.find(W+'tcPr/'+W+'tcW').set(W+'w',str(w))
            e=c.find(W+'p')
            settext(e,str(value))
            keep=e.find(W+'pPr/'+W+'keepNext')
            if keep is not None:keep.set(W+'val','1' if i<len(rows) else '0')
            r.append(c)
        table.append(r)
    return table


def cm(result,mode,code,period='all'):
    return result['tick_confusion'][f'{mode}/{code}/{period}']


def detections(result,mode,code,period='all'):
    row=cm(result,mode,code,period)
    tp=row.get('TP',0)
    return f'{tp}/{tp+row.get("FN",0)}'


def recall(result,mode,code,period='all'):
    row=cm(result,mode,code,period)
    tp=row.get('TP',0)
    return tp/(tp+row.get('FN',0))


def misses(result,mode,code,period):
    row=cm(result,mode,code,period)
    return row.get('FN',0)


def ms(ns):
    return f'{ns/1e6:.6f}'.rstrip('0').rstrip('.').replace('.',',')


def ratio_sessions(result,mode,c):
    s=result['sessions_by_code'][f'{mode}/{c}']
    return f'{s["whole_negative_ever_positive"]}/{s["negative"]}'


def annotate(doc,rels,first,second):
    body=doc.find(W+'body')
    def find(prefix):
        hits=[p for p in body.findall(W+'p') if words(p).startswith(prefix)]
        if len(hits)!=1:raise ValueError(prefix)
        return hits[0]
    anchor=find('Заключение')
    plain=find('Для каждого такта и кода бинарное решение')
    cap=find('Таблица 12 —')
    title=find('9.3. Уведомления')
    figcap=find('Рисунок 7 —')
    sample_table=body.findall(W+'tbl')[-1]
    def add(text,pattern=plain,where=anchor):
        new=deepcopy(pattern);settext(new,text);where.addprevious(new)
        return new
    def add_table(text,labels,rows,widths):
        add(text,cap);anchor.addprevious(word_table(sample_table,labels,rows,widths))
    meta=find('Рабочая журнальная редакция')
    settext(meta,words(meta).replace('v0.28','v0.29'))
    add('9.4. Какая заявка остаётся в очереди',title)
    add('В опыте из раздела 9.3 оцениватель использовал агрегаты очереди и выдавал ложные отметки при совпадении общей глубины. Например, три страницы могут принадлежать одной заявке или двум независимым заявкам длиной две и одна. Проверяли две гипотезы. Во-первых, непрерывная история отдельной заявки позволит устранить ложные отметки в таких сеансах. Во-вторых, сохранение фактически измеренной начальной глубины позволит после перерыва распознать заявку, начало которой потребитель пропустил.')
    add('Обученный W-Q2 и два детерминированных правила W-Q3 и W-Q4 решают одну задачу. Единица означает выполнение в данном сеансе хотя бы одной заявки ровно на три страницы. Страница A — две записи каталога Linux, страница B — 64 байта файла. Для независимой разметки клиент регистрировал вход, возврат и число обработанных страниц.')
    add('W-Q3 связывает последовательные полные снимки по сеансу, эпохе, ресурсу и идентификатору заявки. Сервис помещает в очередь все страницы одной заявки одновременно. Появление нового идентификатора с глубиной 3 при непрерывной нумерации снимков даёт единицу до его исчезновения. Идентификатор с начальной глубиной 4 сохраняет другую метку, когда осталось 3 страницы. После разрыва обнаруженный остаток 1–3 совместим с несколькими исходными длинами. В таком случае выдаётся ноль с причиной неопределённости, если других подтверждённых целевых заявок нет.')
    add('Состав и критерии двух серий фиксировали до сбора. В каждой было 12 новых групп по два сеанса и 150 тактов по 15 мс на сеанс. Для каждого ресурса 12 сеансов целиком отрицательные и 12 положительные. Сравниваемые методы видели одни и те же заявки, включая 2 + 1, убывание глубины 4 → 3, трёхстраничный запрос на фоне других и начало во время разрыва передачи.')
    add('В первом опыте число полностью отрицательных сеансов хотя бы с одной ложной отметкой снизилось с 12/12 у W-Q2 до 0/12 у W-Q3 по каждому ресурсу. В обычном и восстановленном периодах W-Q3 обнаружил 471/521 активный такт A и 468/531 такт B. Для B это 88,14 % при требовании не менее 90 % по каждому коду. Поэтому первый опыт не прошёл совокупный критерий. Полные исходы, включая отключение связи, приведены в таблице 14. Разбор одной наблюдавшейся заявки и ошибки по сочетаниям запросов даны в экспериментальном приложении к v0.28.')
    add('9.5. Восстановление оценки по записи о поступлении',title)
    add('W-Q4 получает дополнительное измерение от источника. При поступлении заявки источник под блокировкой очереди считает и сохраняет фактически размещённые страницы вместе с идентификатором, ресурсом, сеансом, эпохой, версией и временем. Он продолжает измерения при разрыве передачи. Потребитель сверяет сохранённую запись со свежим снимком, проверяет время, глубину и неизменность записи. Журнал эталона ему недоступен.')
    ns={**doc.nsmap,'a':'http://schemas.openxmlformats.org/drawingml/2006/main','pic':'http://schemas.openxmlformats.org/drawingml/2006/picture'}
    figure=deepcopy(doc.xpath('.//w:p[w:r/w:drawing]',namespaces=doc.nsmap)[-1])
    assert not rels.xpath('*[@Id="rId305"]')
    ET.SubElement(rels,'{'+rels.nsmap[None]+'}Relationship',Id='rId305',
                  Type=REL[1:-1]+'/image',Target='media/workflow-admission-v029.png')
    for e in figure.xpath('.//wp:extent | .//a:xfrm/a:ext',namespaces=ns):
        e.set('cx','5450000');e.set('cy','1868571')
    for e in figure.xpath('.//wp:docPr | .//pic:cNvPr',namespaces=ns):
        e.set('id','29');e.set('name','Восстановление оценки после разрыва передачи')
    figure.xpath('.//a:blip',namespaces=ns)[0].set(REL+'embed','rId305')
    anchor.addprevious(figure)
    fc=add('Рисунок 8 — Основания решений после перерыва передачи для четырёхстраничной заявки',figcap)
    keep=fc.find(W+'pPr/'+W+'keepNext')
    if keep is not None:keep.set(W+'val','0')
    add('При отсутствии нового допустимого снимка более 18 мс оба правила выдают по каждому ресурсу ноль с причиной потери наблюдаемости. Источник подвержен общему отказу сервиса. Сохранённая начальная глубина полезна, пока источник продолжает наблюдать очередь, заявка ещё присутствует и новый снимок успел поступить до исходного такта.')
    rows=[]
    for label,result,pair in [('I',first,('q2','q3')),('II',second,('q3','q4'))]:
        for mode in pair:
            for c in 'AB':
                row=cm(result,mode,c)
                assert sum(row.values())==result['registered_ticks_per_arm']
                rows.append([label,'W-'+mode.upper(),c,*(row.get(k,0) for k in ('TP','FN','FP','TN','unknown')),
                             ratio_sessions(result,mode,c)])
    add_table('Таблица 14 — Исходы на всех 3600 тактах каждого ресурса в каждом варианте',
              ['Серия','Метод','Код','TP','FN','FP','TN','?','Ложные сеансы'],rows,
              [830,900,770,900,880,880,880,620,1570])
    add('TP и TN — верные положительные и отрицательные ответы. FN — пропуски работы, FP — ложные отметки, знак вопроса — неизвестный эталон. В последнем столбце знаменатель — все сеансы без целевой заявки данного ресурса за период наблюдения. Ложная единица в положительном сеансе в его числитель не входит. В опытах I и II использованы разные сеансы. Выигрыш W-Q4 измеряется по сравнению с W-Q3 внутри опыта II.')
    periods=['ordinary','silence','restored','available']
    names=['До отключения','Передача отключена','После восстановления','До и после суммарно']
    add_table('Таблица 15 — Обнаруженные / эталонно активные такты во втором опыте',
              ['Период','W-Q3, A','W-Q4, A','W-Q3, B','W-Q4, B'],
              [[label,*[detections(second,m,c,period) for c in 'AB' for m in ['q3','q4']]]
               for label,period in zip(names,periods,strict=True)],[2800,1400,1400,1400,1400])
    ok=all(ratio_sessions(second,'q4',c).startswith('0/') and recall(second,'q4',c,'available')>=.9 and
           misses(second,'q4',c,'restored')<misses(second,'q3',c,'restored') for c in 'AB')
    assert all(v['n']==3600 for v in second['local_receiver_delivery_ns'].values()) and ok==second['pass_all']
    qual='выполнен' if ok else 'не выполнен'
    add(f'Во втором опыте требовалось для каждого кода получить ноль ошибочно отмеченных отрицательных сеансов, не менее 90 % полноты до и после разрыва, меньше пропусков после восстановления, чем у парного W-Q3, и выдать ответ на каждом такте. Совокупный критерий {qual}. После восстановления число пропусков изменилось с {misses(second,"q3","A","restored")} до {misses(second,"q4","A","restored")} для A и с {misses(second,"q3","B","restored")} до {misses(second,"q4","B","restored")} для B. Во время отключения оцениватель W-Q4 пропустил {misses(second,"q4","A","silence")} активных тактов A и {misses(second,"q4","B","silence")} тактов B.')
    assert second['null_proof_ablation_matches_q3'] and not any(second['paired'][f'{c}/all'].get('worsened',0) for c in 'AB')
    add('Независимый пересчёт подтвердил происхождение каждого из 46 исправлений A и 57 исправлений B. Соответствующая заявка поступила во время перерыва передачи и ещё выполнялась после восстановления. Новых ошибок относительно парного W-Q3 не появилось. При исключении всех записей о начальной глубине получены те же 3600 пар решений, что у W-Q3.')
    add('Последующая сверка границ объясняет десять оставшихся пропусков B при доступной передаче. На девяти тактах вызывающий процесс уже начал операцию, а страницы ещё не поступили в очередь. На одном такте последняя страница уже покинула очередь, а ответ ещё не вернулся клиенту. На всех десяти тактах клиентский эталон обозначал работу, хотя очередь этой заявки была пуста. Эти наблюдения входят в число ошибок W-Q4.')
    rows=[]
    for label,result in [('I',first),('II',second)]:
        for mode,timing in sorted(result['local_receiver_delivery_ns'].items()):
            rows.append([label,'W-'+mode.upper(),f'{timing["n"]}/{result["registered_ticks_per_arm"]}',
                         ms(timing['p95_ns']),ms(timing['max_ns']),timing['late_over_15ms']])
    add_table('Таблица 16 — Доставка пары двоичных ответов отдельному процессу на том же узле',
              ['Опыт','Вариант','Доставлено / назначено','p95, мс','Макс., мс','Позже 15 мс'],rows,
              [780,1130,1960,1500,1500,1530])
    add('Задержку отсчитывали от назначенного момента решения до фактического получения пары ответов. Просроченные ответы сохранены за исходными тактами. Для воспроизведения I и II в каталоге Lab02 предусмотрены workflow_queue_lineage и workflow_queue_admission соответственно. В каждом каталоге registration.json связывает программу с предварительным протоколом, а measured/result.json — итог с контрольными суммами записей. Независимый пересчёт читает наблюдения и интервалы вызовов.')
    def replace_start(prefix,text):settext(find(prefix),text)
    def den(mode,c):return detections(second,mode,c,'available')
    lag=second['local_receiver_delivery_ns']['q4']
    head='Аннотация. Контроллер адаптивной защиты должен учитывать, какая работа ещё продолжается в наблюдаемом сеансе. Для перечисления каталога (A) и чтения файла (B) исследована задача обнаружения заявки ровно на три страницы при параллельных обращениях, разрывах передачи и задержках. Независимый клиент фиксировал интервалы выполнения. Оцениватель получал только измерения, доступные к исходному такту. На 160 независимых сеансах обученные логистические модели W-Q2 обнаружили 562/583 активных тактов A и 562/579 тактов B. При тех же шести признаках минимум наблюдаемых ошибок равен 42 и 31, у модели было 42 и 33. При нагрузке из перекрывающихся заявок на две и одну страницу W-Q2 ошибочно отметил 12/12 отрицательных сеансов каждого кода. В новой парной серии правило W-Q3 проследило историю каждой заявки и сократило число таких сеансов до 0/12, однако для B полнота до и после разрыва составила 468/531.'
    replace_start('Аннотация.',head+f' В следующей зарегистрированной серии на 24 новых сеансах правило W-Q4 сохранило фактически измеренную начальную глубину. До отключения и после восстановления оно обнаружило {den("q4","A")} активных тактов A и {den("q4","B")} тактов B. Доставлены все {lag["n"]} пар ответов, позже 15 мс получено {lag["late_over_15ms"]}. Остались пропуски при потере связи. Результат характеризует наблюдаемую работу. Вывод о фазе атаки требует независимого контекста.')
    replace_start('Abstract.',f'Abstract. An adaptive defense controller needs to know which work is still in progress within a session. We study three-page directory enumeration (A) and file reading (B) under concurrent requests, transmission loss and delayed delivery. An independent caller records execution intervals. The estimator only admits observations available before each decision tick. On a held-out series of 160 sessions, fitted logistic models (W-Q2) detected 562/583 and 562/579 active ticks for A and B. On this test set, the empirical minimum numbers of errors for deterministic classifiers restricted to the same six features were 42 and 31, compared with 42 and 33 for W-Q2. Under overlapping two-page and one-page requests, W-Q2 marked 12/12 wholly negative sessions per code. A paired series tested a prespecified rule (W-Q3) that followed individual requests. This reduced the counts to 0/12, but recall for B across ordinary and restored periods was 468/531. A further preregistered series on 24 new sessions tested W-Q4, a rule retaining measured admission depth. Across ordinary and restored periods, W-Q4 detected {den("q4","A")} active ticks for A and {den("q4","B")} for B. All {lag["n"]} pairs of estimates reached a separate local process, with {lag["late_over_15ms"]} arriving later than 15 ms. Misses persisted during transmission loss. The measurements establish current workflow. Inferring an attack phase requires independently corroborated context.')
    replace_start('На источнике дескрипторов при полном покрытии',
                  'На источнике дескрипторов при полной выдаче обнаружены только 29/574 и 25/571 активных тактов. Для инструментированной очереди обученный W-Q2 достиг 562/583 и 562/579 на своей независимой серии с 3/80 ложных сеансов по каждому ресурсу. На более сложном фоне перекрывающиеся обычные запросы давали те же признаки. Уведомления об изменениях очереди устранили ошибки первого такта у границ в отдельной серии, однако оцениватель ошибочно отметил все 12/12 сеансов без целевой операции по каждому коду.')
    tail=find('Использование искусственного интеллекта.')
    add(f'В первой серии с идентификаторами заявок W-Q3 снизил число ошибочно отмеченных отрицательных сеансов до 0/12 для каждого ресурса. Во второй серии после восстановления связи W-Q4 обнаружил {detections(second,"q4","A","restored")} активных тактов A и {detections(second,"q4","B","restored")} тактов B благодаря сохранённому измерению. Выдача, ошибки и задержка измерены раздельно. Обучаемый вариант на этом источнике предстоит проверить отдельно на независимых частях для обучения, калибровки, выбора порога и испытания. Для переноса в межзонный контур и распознавания действий атакующего требуются самостоятельные эксперименты.',where=tail)


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=HERE/'article2.v0.29.docx')
    out=parser.parse_args().output
    source=HERE/'article2.v0.28.docx'
    assert sha(source)=='2ab470edda3565db3f44127cda4b4adb0025fb1d744bea1c4f483a3dab87aa0d'
    first=trial('workflow_queue_lineage')
    second=trial('workflow_queue_admission')
    with ZipFile(source) as previous:
        members=previous.infolist()
        parts={m.filename:previous.read(m) for m in members}
    doc=ET.fromstring(parts['word/document.xml'])
    rels=ET.fromstring(parts['word/_rels/document.xml.rels'])
    annotate(doc,rels,first,second)
    for name,node in [('word/document.xml',doc),('word/_rels/document.xml.rels',rels)]:
        parts[name]=ET.tostring(node,encoding='UTF-8',xml_declaration=True,standalone=True)
    for name in ['word/header1.xml','word/footer1.xml','docProps/core.xml']:
        parts[name]=parts[name].replace(b'v0.28',b'v0.29')
    with ZipFile(out,'x') as output:
        for member in members:
            output.writestr(member,parts[member.filename])
        picture=ZipInfo('word/media/workflow-admission-v029.png', date_time=(2026,12,12,0,0,0))
        output.writestr(picture,drawing(),compress_type=ZIP_DEFLATED)
    print(out,sha(out))


if __name__=='__main__':
    main()
