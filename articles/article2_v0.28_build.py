"""Extend the preserved v0.27 manuscript using checked Lab02 results."""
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


def contents(p):
    return ''.join(p.itertext(W + 't'))


def replace_text(p, value):
    run = deepcopy(p.find(W + 'r'))
    for sub in list(run):
        if sub.tag != W + 'rPr':
            run.remove(sub)
    for sub in list(p):
        if sub.tag != W + 'pPr':
            p.remove(sub)
    ET.SubElement(run, W + 't').text = value
    p.append(run)


def xml(node):
    return ET.tostring(node, encoding='UTF-8', xml_declaration=True, standalone=True)


def math_support(formula):
    equation = formula.find(M+'oMath')
    for element in list(equation):
        equation.remove(element)
    def run(parent, value):
        text = ET.SubElement(ET.SubElement(parent, M+'r'), M+'t')
        text.set(XML_SPACE, 'preserve')
        text.text = value
    def sub(parent, base, index):
        expr = ET.SubElement(parent,M+'sSub')
        run(ET.SubElement(expr,M+'e'),base)
        run(ET.SubElement(expr,M+'sub'),index)
    sub(equation,'E','min,k')
    run(equation,' = ')
    summation = ET.SubElement(equation,M+'nary')
    prop=ET.SubElement(summation,M+'naryPr')
    ET.SubElement(prop,M+'chr').set(M+'val','∑')
    ET.SubElement(prop,M+'supHide').set(M+'val','1')
    run(ET.SubElement(summation,M+'sub'),'x')
    ET.SubElement(summation,M+'sup')
    expr=ET.SubElement(summation,M+'e')
    run(expr,'min(')
    sub(expr,'n','k,0')
    run(expr,'(x), ')
    sub(expr,'n','k,1')
    run(expr,'(x)).')
    for t in formula.iter(W+'t'):
        t.text = t.text.replace('(8)','(9)') if t.text else None


def diagram():
    fig,ax=plt.subplots(figsize=(8,2.52))
    ax.set(xlim=(0,1),ylim=(0,1)); ax.axis('off')
    def box(x,y,w,h,label,shade):
        ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.005,rounding_size=0.012',
                                   facecolor=shade,edgecolor='#354558',linewidth=1.2))
        ax.text(x+w/2,y+h/2,label,ha='center',va='center',fontsize=10,color='#162734',linespacing=1.2)
    def arrow(x,y,u,v):
        ax.annotate('',xy=(u,v),xytext=(x,y),arrowprops={'arrowstyle':'->','color':'#354558','lw':1.2})
    box(.01,.58,.285,.28,'Опрос каждые 4 мс\nСнимок очереди сеанса','#e9eff3')
    box(.01,.14,.285,.28,'Изменение счётчиков\nСнимок очереди сеанса','#e6efe7')
    box(.40,.39,.255,.32,'Проверка сеанса\nи времени приёма < t','#f8f2e7')
    box(.75,.39,.235,.32,'Замороженный W-Q2\nРешения A и B\nкаждые 15 мс','#e9eff3')
    arrow(.307,.725,.392,.615);arrow(.307,.28,.392,.485);arrow(.663,.55,.739,.55)
    ax.text(.50,.055,'Вход с уведомлениями объединяет оба пути. В варианте с опросом действует только верхний путь.',
            ha='center',fontsize=8.6,color='#273845')
    fig.subplots_adjust(left=.01,right=.99,top=.98,bottom=.02)
    buf=BytesIO();fig.savefig(buf,format='png',dpi=215,bbox_inches='tight',pad_inches=.05);plt.close(fig)
    return buf.getvalue()


def insert_figure(doc, illustration, rels):
    ns={**doc.nsmap,'a':'http://schemas.openxmlformats.org/drawingml/2006/main',
        'pic':'http://schemas.openxmlformats.org/drawingml/2006/picture'}
    new_name='media/workflow-notify-v028.png'
    assert not rels.xpath('*[@Id="rId304"]')
    ET.SubElement(rels,'{'+rels.nsmap[None]+'}Relationship',Id='rId304',
                  Type=REL[1:-1]+'/image',Target=new_name)
    for e in illustration.xpath('.//wp:extent | .//a:xfrm/a:ext',namespaces=ns):
        e.set('cx','5450000');e.set('cy','1700000')
    for e in illustration.xpath('.//wp:docPr | .//pic:cNvPr',namespaces=ns):
        e.set('id','28');e.set('name','Два пути поступления показаний одной очереди')
    illustration.xpath('.//a:blip',namespaces=ns)[0].set(REL+'embed','rId304')
    return 'word/'+new_name


def populate(doc, rels, trial):
    b=doc.find(W+'body')
    def find(prefix):
        matches=[p for p in b.findall(W+'p') if contents(p).startswith(prefix)]
        if len(matches)!=1:
            raise ValueError(f'paragraph anchor is ambiguous: {prefix}')
        return matches[0]
    head=find('9.1. Выдача решений')
    anchor=find('Заключение')
    body=find('Для каждого такта и кода бинарное решение')
    def add(pattern,text):
        p=deepcopy(pattern);replace_text(p,text);anchor.addprevious(p);return p
    def paragraph(text): return add(body,text)
    def table(labels, rows, colwidths):
        source=b.findall(W+'tbl')[-1]
        t=deepcopy(source)
        first,rest=t.findall(W+'tr')[:2]
        for row in t.findall(W+'tr'): t.remove(row)
        grid=t.find(W+'tblGrid')
        for col in list(grid): grid.remove(col)
        for width in colwidths: ET.SubElement(grid,W+'gridCol').set(W+'w',str(width))
        for i, values in enumerate((labels,*rows)):
            r=deepcopy(first if i==0 else rest)
            cells=r.findall(W+'tc')
            for c in cells: r.remove(c)
            for j,(value, width) in enumerate(zip(values,colwidths,strict=True)):
                c=deepcopy(cells[min(j,len(cells)-1)])
                c.find(W+'tcPr/'+W+'tcW').set(W+'w',str(width))
                cp=c.find(W+'p')
                replace_text(cp,value)
                if i < len(rows):
                    props=cp.find(W+'pPr')
                    kn=props.find(W+'keepNext')
                    if kn is None:
                        kn=ET.SubElement(props,W+'keepNext')
                    kn.set(W+'val','1')
                r.append(c)
            t.append(r)
        anchor.addprevious(t)
    version=find('Рабочая журнальная редакция')
    replace_text(version,contents(version).replace('v0.27','v0.28'))
    add(head,'9.2. Какие ошибки различимы по шести признакам очереди')
    paragraph('На зафиксированной независимой серии W-Q2 проверено, дают ли одинаковые входы разные эталонные ответы. Для такта x хранит количество незавершённых страниц A и B, наибольшую текущую остаточную глубину заявки каждого типа и наибольшую ранее виденную глубину по каждому типу за непрерывный период занятости. Один и тот же x может соответствовать двум разным моментам выполнения. Все 3360 тактов этой серии имели пригодный снимок, поэтому маски наличия признаков на ней постоянны.')
    paragraph('Пусть nₖ,₀(x) и nₖ,₁(x) обозначают число известных отрицательных и положительных эталонов кода k при одном и том же x. Детерминированное правило выдаёт единственное значение для всех повторений x. Наименьшее возможное число ошибок внутри этой группы равно меньшему из двух счётчиков. Сумма по наблюдавшимся значениям даёт точную нижнюю границу числа ошибок на данной выборке.')
    eq=deepcopy(next(p for p in b.findall(W+'p') if p.find(M+'oMath') is not None and '(8)' in contents(p)))
    math_support(eq);anchor.addprevious(eq)
    cap=find('Таблица 10 —')
    add(cap,'Таблица 11 — Совпадения входов и ошибки двоичного решения на TEST')
    table(['Код','Такты с известным эталоном','Различные x','x с двумя метками','Минимум ошибок','Ошибки W-Q2'],
          [('A','3360','62','11','42','42'),('B','3325','62','8','31','33')],[690,1660,1400,1580,1600,1570])
    paragraph('Например, вся шестёрка признаков равнялась нулю и на 15 активных тактах A, и на 2214 неактивных. Для B соответствующие числа равны 12 и 2204. Неизвестный эталон B на 35 тактах исключён из обоих счётчиков. Любое другое детерминированное правило над той же шестёркой на этой серии могло бы устранить максимум две ошибки B и ни одной ошибки A в общем числе ошибок соответствующего кода. Выбор разных порогов способен менять соотношение пропусков и ложных отметок.')
    paragraph('Граница (9) рассчитана после открытия TEST и относится к его точным входам и известным меткам. Её достижение на новых сеансах потребовало бы независимой проверки. Дополнительное измерение между очередными опросами способно изменить сам вектор x. Эту возможность проверяли в следующей серии.')
    add(head,'9.3. Уведомления об изменениях очереди между опросами')
    paragraph('На одной инструментированной станции для каждого сеанса одновременно выполнялись две копии замороженного оценивателя. Первая получала снимок счётчиков каждые 4 мс. Вторая получала те же снимки и уведомление при изменении любого из четырёх текущих счётчиков. Сервис формировал уведомление при обновлении очереди. В расчёт текущего такта допускались только показания того же сеанса, уже полученные к моменту решения. Привязка, веса, пороги 0,35 и период решений 15 мс были общими. Начало и возврат операции регистрировал отдельный клиент.')
    figure=deepcopy(doc.xpath('.//w:p[w:r/w:drawing]',namespaces=doc.nsmap)[-1])
    image_path=insert_figure(doc,figure,rels);anchor.addprevious(figure)
    add(find('Рисунок 6 —'), 'Рисунок 7 — Поступление показаний для двух вариантов W-Q2')
    paragraph('До сбора объявлены два исхода по каждому коду. Первый — пропуск первого определённо положительного такта после начала трёхстраничной операции. Второй — ложная активность на первом определённо отрицательном такте после её возврата. Для совместного улучшения оба счётчика должны уменьшиться по обоим кодам. При сравнении выбирали границы во время обычной работы и после восстановления, до следующего однотипного вызова. Во время общего разрыва источника состояния считали отдельно.')
    describe_trial(trial,paragraph,table,cap,add)
    update_abstracts(trial,find)
    return image_path


def read_trial():
    raw=(LAB/'workflow_queue_notify/measured/result.json').read_bytes()
    if sha256(raw).hexdigest()!='309c7ae987e3d033d29a046e2fab5d2b0c6cb6539ee975acf639dd12d7c74e0e':
        raise ValueError('unexpected v0.28 notification study results')
    result=json.loads(raw)
    reg=LAB/'workflow_queue_notify/registration.json'
    if result['registration_sha256']!=sha256(reg.read_bytes()).hexdigest():
        raise ValueError('notification trial registration differs')
    if (result['groups'],result['unique_sessions'],result['ticks_per_session']) != (12,24,130):
        raise ValueError('unexpected held-out trial design')
    return result


def fraction(x,den):
    return f'{x}/{den}'


def primary_results(trial,mode,code):
    r=trial['boundaries_and_sessions'][f'{mode}/{code}/available_periods']
    return tuple(fraction(r.get(k+'_first_errors',0),r[k+'_opportunities']) for k in ('entry','exit'))


def ms(ns):
    return f'{ns/1e6:.6f}'.rstrip('0').rstrip('.').replace('.',',')


def describe_trial(trial,paragraph,table,cap,add):
    modes=('poll','notify')
    bounds=trial['boundaries_and_sessions']
    n=trial['total_ticks_per_arm']
    assert n==3120
    paragraph('Собраны 12 новых групп, по два одновременно работающих сеанса в каждой. В одном сеансе было 130 тактов. Для каждого из A и B проводились короткие и длительные вызовы, операции с перекрытием и однотипная фоновая работа из заявок на две и одну страницу. Проверяли также отсутствие целевой операции и отказ при ошибочной маршрутизации свидетельства другому сеансу. Обе копии наблюдали один и тот же сервис, привязанный к монотонным часам гостевой Linux.')
    rows=[(c,*primary_results(trial,'poll',c),*primary_results(trial,'notify',c)) for c in ('A','B')]
    add(cap,'Таблица 12 — Ошибки на первом такте после подтверждённой границы, число ошибок / число проверяемых границ')
    table(['Код','Опрос, начало','Опрос, возврат','С уведомлениями, начало','С уведомлениями, возврат'],
          rows,[810,1700,1750,2020,2220])
    achieved=trial['registered_primary_both_boundaries_improved_for_both_codes']
    paragraph(('Зарегистрированный критерий совместного улучшения выполнен. ' if achieved else
               'Зарегистрированный критерий совместного улучшения не выполнен. ')+
              'Начало и возврат относятся к разным границам: один удачно отмеченный вызов может дать ошибку на первом такте после его завершения. Каждая дробь в таблице 12 отвечает только на вопрос об указанной границе.')
    matrix=trial['confusion']
    rows=[]
    for mode,title in (('poll','Опрос'),('notify','С уведомлениями')):
        for c in ('A','B'):
            tab=matrix[f'{mode}/{c}/all']; sessions=bounds[f'{mode}/{c}/session']
            rows.append((title,c, fraction(tab.get('TP',0),tab.get('TP',0)+tab.get('FN',0)),
                         str(tab.get('FP',0)), fraction(sessions.get('negative_ever_marked',0),sessions['negative']),
                         str(tab.get('unknown',0))))
    add(cap,'Таблица 13 — Распознавание работы на всех тактах, включая разрыв источника')
    table(['Получение данных','Код','Найдено / активно','Ложные такты','Ложные сеансы / без задачи','Эталон неизвестен'],
          rows,[1650,740,1430,1360,1700,1620])
    for mode in modes:
        for c in ('A','B'):
            sess=bounds[f'{mode}/{c}/session']
            if (sess['negative'],sess['negative_ever_marked'])!=(12,12):
                raise ValueError('negative-session result differs from the checked paper')
    paragraph('В обоих вариантах по каждому коду хотя бы одна ложная отметка появилась во всех 12 из 12 сеансов, где целевая операция отсутствовала на всём интервале. В этих сеансах выполнялись перекрывающиеся однотипные запросы на две и одну страницу. Уведомления быстрее передавали изменение их глубины, но признаки по-прежнему не указывали, принадлежат ли все страницы одной трёхстраничной заявке. На этой нагрузке прежняя эмпирическая доля 3/80 ложных сеансов и критерий ≤5 % из таблицы 10 не воспроизвелись.')
    lag=trial['local_receiver_delivery_ns']
    pp,nn=[lag[k] for k in modes]
    paragraph(f'По отдельной записи процесса-получателя доставлено {pp["n"]}/{n} пар оценок при опросе и {nn["n"]}/{n} при включённых уведомлениях. Задержка от исходного такта до получения для этих режимов составила соответственно {ms(pp["p95_ns"])} и {ms(nn["p95_ns"])} мс по 95-му процентилю, {ms(pp["max_ns"])} и {ms(nn["max_ns"])} мс для максимума. Позже 15 мс поступило {pp["over_15ms"]} и {nn["over_15ms"]} пар. Оба режима действовали на одном хосте.')
    period='silence'
    source=trial['source']
    cA,cB=[matrix[f'notify/{c}/{period}'] for c in ('A','B')]
    paragraph(f'За 180 мс общего отключения новых данных в каждом сеансе режим с уведомлениями пропустил {fraction(cA.get("FN",0),cA.get("TP",0)+cA.get("FN",0))} активных тактов A и {fraction(cB.get("FN",0),cB.get("TP",0)+cB.get("FN",0))} активных тактов B. На начале интервала последнее измерение ещё может укладываться в разрешённый возраст 18 мс. Всего отклонено {source["foreign_rejected"]} уведомлений, направленных в чужой сеанс. Опыт проверяет моменты изменения наблюдаемой работы. Интерпретация этих событий как действий нарушителя требует независимого подтверждения контекста.')


def update_abstracts(trial,find):
    ap,ae=primary_results(trial,'poll','A'); an,ane=primary_results(trial,'notify','A')
    bp,be=primary_results(trial,'poll','B'); bn,bne=primary_results(trial,'notify','B')
    met=trial['registered_primary_both_boundaries_improved_for_both_codes']
    ru=find('Аннотация.')
    replace_text(ru,'Аннотация. При изменении инфраструктуры контроллеру защиты важно знать, какая работа ещё выполняется в наблюдаемом сеансе. Поставлена задача различения продолжающегося трёхстраничного запроса и серии обращений к тому же ресурсу. Эталон задают независимо зарегистрированные интервалы выполнения. Для перечисления каталога (A) и чтения файла (B) обучены отдельные логистические модели. На каждом такте учитываются только измерения, поступившие до его начала. В независимой серии из 160 сеансов память глубины очереди позволила обнаружить 562/583 активных тактов A и 562/579 тактов B. По каждому коду ложные отметки получены в 3/80 отрицательных сеансов. На этой выборке любое детерминированное правило над шестью признаками допускает минимум 42 ошибки A и 31 ошибку B. У обученного оценивателя 42 и 33 ошибки соответственно. '+
                 f'В новой серии на 24 сеансах введены уведомления об изменениях той же очереди между периодическими опросами. Доля пропущенных первых тактов после начала вызова составила при опросе {ap} и {bp}, с уведомлениями {an} и {bn} для A и B соответственно. '+
                 ('Улучшение одновременно на начале и возврате подтверждено для обоих кодов.' if met else 'Заранее заданное совместное улучшение на начале и возврате по обоим кодам не подтверждено.')+
                 ' В новой серии ложные отметки получили все 12/12 отрицательных сеансов каждого кода. Срок доставки 15 мс превышен на 13/3120 тактах при опросе и на 14/3120 с уведомлениями. Для интерпретации наблюдаемой работы как состояния атаки требуется независимо подтверждённый контекст.')
    en=find('Abstract. A defensive')
    replace_text(en,'Abstract. An adaptive defense controller needs to know which work is still in progress within a session when infrastructure bindings change. We distinguish an ongoing three-page request from separate calls to the same resource. An independent caller records execution boundaries for the reference labels. We fit separate logistic heads for directory enumeration (A) and file reading (B), admitting only measurements received before the original decision tick. On a held-out series of 160 sessions, retaining the observed peak queue depth detected 562/583 active ticks for A and 562/579 for B. Each head flagged 3/80 negative sessions. Grouping identical inputs yields an empirical lower bound for deterministic classifiers restricted to the same six features on this test set: 42 errors for A and 31 for B. The fitted estimator made 42 and 33 errors, respectively. '+
                 f'A separate prospective study of 24 sessions added queue-change notifications between periodic polls. The fractions of missed first active ticks were {ap} and {bp} under polling, and {an} and {bn} with notifications, for A and B respectively. '+
                 ('Both heads met the prespecified joint criterion for improved onset and completion detection.' if met else 'The prespecified joint criterion for improved onset and completion detection in both heads was not met.')+
                 ' Both variants flagged all 12/12 negative sessions per code in this study. The 15 ms delivery deadline was missed on 13/3120 ticks with polling and 14/3120 with notifications. Inferring an attack phase requires independently corroborated security context.')
    p=find('На источнике дескрипторов при полном покрытии')
    replace_text(p, contents(p)+
                f' На независимой серии очереди даже знание эталонных ответов при выборе правила над шестью зафиксированными входами дало бы минимум 42 ошибки A и 31 ошибку B. В отдельной серии уведомления устранили ошибки первого такта после начала и возврата для обеих операций. После возврата наблюдалось {ae} и {be} ошибочных первых тактов при опросе, {ane} и {bne} с уведомлениями. Однако в каждой группе из 12 полностью отрицательных сеансов все 12 получили ложную отметку. При обоих способах получения данных зарегистрированы опоздания более 15 мс. Перенос результатов требует собственных измерений на фоновой нагрузке и независимой разметки в целевой системе.')


def main():
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=HERE/'article2.v0.27.docx')
    parser.add_argument('--output',type=Path,default=HERE/'article2.v0.28.docx')
    args=parser.parse_args()
    if sha256(args.source.read_bytes()).hexdigest()!='4dc9923b8cbb5241be351cd9410c880de71fbd8f45e0140b25899c22976e5263':
        raise ValueError('unexpected v0.27 source')
    trial=read_trial()
    with ZipFile(args.source) as z:
        members=z.infolist()
        parts={m.filename:z.read(m) for m in members}
    doc=ET.fromstring(parts['word/document.xml'])
    rels=ET.fromstring(parts['word/_rels/document.xml.rels'])
    image_path=populate(doc,rels,trial)
    parts['word/document.xml']=xml(doc);parts['word/_rels/document.xml.rels']=xml(rels)
    for name in ('word/header1.xml','word/footer1.xml','docProps/core.xml'):
        parts[name]=parts[name].replace(b'v0.27',b'v0.28')
    with ZipFile(args.output,'x') as out:
        for m in members: out.writestr(m,parts[m.filename])
        picture=ZipInfo(image_path,date_time=(2026,12,12,0,0,0))
        out.writestr(picture,diagram(),compress_type=ZIP_DEFLATED)
    print(args.output, sha256(args.output.read_bytes()).hexdigest())


if __name__=='__main__':
    main()
