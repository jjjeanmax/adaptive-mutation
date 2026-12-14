"""Scoped Article 5 revision: preserve existing native equations and layout."""
from __future__ import annotations
import argparse, copy, json, re
from pathlib import Path
from docx import Document
from docx.shared import Cm, Pt
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn


def put_runs(p, text):
    text=text.replace('`','')
    for child in list(p._p):
        if child.tag != qn('w:pPr'): p._p.remove(child)
    chunks = re.split(r'(\*\*.*?\*\*)', text)
    for c in chunks:
        r=p.add_run(c[2:-2] if c.startswith('**') and c.endswith('**') else c)
        if c.startswith('**') and c.endswith('**'): r.bold=True


def set_cell(cell, text, *, header=False):
    cell.text=''
    p=cell.paragraphs[0]
    p.paragraph_format.first_line_indent=Cm(0)
    p.paragraph_format.space_before=Pt(3)
    p.paragraph_format.space_after=Pt(3)
    p.paragraph_format.line_spacing=1.0
    p.alignment=WD_ALIGN_PARAGRAPH.LEFT
    put_runs(p,text)
    for r in p.runs:
        r.font.name='Times New Roman';r.font.size=Pt(10)
        if header:r.bold=True


def insert_blocks(doc, anchor, text, root):
    lines=text.splitlines();i=0
    while i<len(lines):
        line=lines[i].strip();i+=1
        if not line:continue
        if line == '\\[':
            math_lines=[]
            while i<len(lines) and lines[i].strip() != '\\]':
                math_lines.append(lines[i]);i+=1
            assert i<len(lines) and '\\frac{19}{20}' in ''.join(math_lines)
            i+=1
            p=doc.add_paragraph(style='Equation');p.alignment=WD_ALIGN_PARAGRAPH.CENTER
            om=OxmlElement('m:oMath')
            def mr(parent,t):
                r=OxmlElement('m:r');q=OxmlElement('m:t');q.text=t;r.append(q);parent.append(r)
            def delim(parent,left,right):
                d=OxmlElement('m:d');pr=OxmlElement('m:dPr')
                for tag,val in [('m:begChr',left),('m:endChr',right)]:
                    q=OxmlElement(tag);q.set(qn('m:val'),val);pr.append(q)
                d.append(pr);e=OxmlElement('m:e');d.append(e);parent.append(d);return e
            mr(om,'20');paren=delim(om,'(',')');mr(paren,'1−')
            frac=OxmlElement('m:f')
            for tag,t in [('m:num','19'),('m:den','20')]:
                q=OxmlElement(tag);mr(q,t);frac.append(q)
            paren.append(frac);mr(om,'=1,   ')
            for label,tail in [('до','=1−0=1,   '),('после','=1−1=0.')]:
                ss=OxmlElement('m:sSub');e=OxmlElement('m:e');mr(e,'B');ss.append(e)
                s=OxmlElement('m:sub');mr(s,label);ss.append(s);om.append(ss);mr(om,tail)
            p._p.append(om);anchor._p.addprevious(p._p);continue
        if line.startswith('|'):
            rows=[line]
            while i<len(lines) and lines[i].strip().startswith('|'):
                rows.append(lines[i].strip());i+=1
            data=[[c.strip() for c in x.strip('|').split('|')] for x in rows]
            data=[r for r in data if not all(re.fullmatch(r'[-: ]+',c) for c in r)]
            table=doc.add_table(rows=len(data), cols=len(data[0]))
            table.autofit=False
            table.style='Table Grid'
            widths=[5.3,3.2,3.2,4.8] if len(data[0])==4 else [8.5,4.0,4.0]
            for col,w in zip(table.columns,widths):col.width=Cm(w)
            for ri,row in enumerate(data):
                for ci,val in enumerate(row):
                    cell=table.cell(ri,ci);cell.width=Cm(widths[ci]);set_cell(cell,val,header=ri==0)
                    if ri==0:
                        shd=OxmlElement('w:shd');shd.set(qn('w:fill'),'E8EEF4');cell._tc.get_or_add_tcPr().append(shd)
                trPr=table.rows[ri]._tr.get_or_add_trPr()
                trPr.append(OxmlElement('w:cantSplit'))
            repeat=OxmlElement('w:tblHeader');table.rows[0]._tr.get_or_add_trPr().append(repeat)
            anchor._p.addprevious(table._tbl)
            continue
        if line.startswith('@figure '):
            name,caption=line[8:].split('|',1)
            p=doc.add_paragraph();p.alignment=WD_ALIGN_PARAGRAPH.CENTER
            p.paragraph_format.first_line_indent=Cm(0)
            p.paragraph_format.keep_with_next=True
            p.add_run().add_picture(str(root/'figures'/name.strip()),width=Cm(11.5))
            anchor._p.addprevious(p._p)
            p=doc.add_paragraph(style='Caption');put_runs(p,caption.strip());anchor._p.addprevious(p._p)
            continue
        style='Normal'
        if line.startswith('## '):style='Heading 2';line=line[3:]
        elif line.startswith('# '):style='Heading 1';line=line[2:]
        elif line.startswith('@caption '):style='Caption';line=line[9:]
        elif line.startswith('- '):style='List Bullet';line=line[2:]
        p=doc.add_paragraph(style=style);put_runs(p,line)
        if style=='Caption':p.paragraph_format.keep_with_next=True
        anchor._p.addprevious(p._p)


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--root',type=Path,required=True)
    ap.add_argument('--input-docx',type=Path,required=True);ap.add_argument('--input-md',type=Path,required=True)
    args=ap.parse_args();root=args.root
    f=json.loads((root/'publication_facts.json').read_text())
    doc=Document(args.input_docx);old=list(doc.paragraphs);md=args.input_md.read_text()
    original_texts=[p.text for p in old]
    substitutions={
      5:'Рабочая редакция v0.7 от 14 декабря 2026 г.',
      6:'**Аннотация.** Раздельная проверка оценивателя состояния, алгоритма выбора и исполнителя мутации не устанавливает сохранения оснований решения к моменту его применения. Цель работы — разработать и проверить протокол согласования этих оснований. Метод объединяет условия конкретного действия, версии прочитанных данных, временные ограничения всех влияющих кандидатов, текущий бюджет и отдельное подтверждение физического постусловия. Сформулированы условия согласованности и границы переноса свойства на удалённое исполнение. Реализован локальный координатор с неизменённым многокритериальным селектором предшествующей работы. В заранее зафиксированной серии выполнены 144 эпизода в шести условиях. В каждом из четырёх условий утраты оснований предварительная проверка допустила старое действие в 12/12 эпизодов, а повторная согласованная проверка отклонила его в 12/12. При неизменных основаниях и завершении посторонней заявки оба варианта сохранили активность: по 12/12 исполнений в каждом условии. Постусловия проверены HTTP-запросами; учтены все 2 880 назначенных штатных операций. Пассивная проверка 96 архивных выходов оценивателя сохранила запрет активного действия при наличии q0. Новая серия проверяет механизм согласования на локальной службе при объявленных входах. Выигрыш полного контура по конечному исходу атаки остаётся предметом отдельного испытания.',
      9:'**Abstract.** Separate validation of state estimation, action selection and mutation execution does not establish that the premises of a decision remain valid when it is applied. This study develops and evaluates a coordination protocol that combines action-specific conditions, versions of all decision-relevant inputs, temporal predicates of competing candidates, the current service budget and a separate physical postcondition check. A local coordinator reuses the unchanged multicriteria selector from the preceding study. A preregistered mechanism experiment contains 144 episodes across six conditions. In each of four premise-invalidating conditions, the precheck control applied the stale decision in 12/12 episodes, whereas coordinated revalidation rejected it in 12/12. Both protocols retained 12/12 active executions in each of two admissible conditions: unchanged premises and completion of an unrelated task. HTTP probes checked physical outcomes, and all 2,880 assigned legitimate operations remained in the denominator. A separate offline audit kept all 96 archived estimator outputs containing q0 on HOLD. The new experiment evaluates local execution coordination under declared engineering inputs. It does not establish an improvement in the terminal attack outcome of a complete defense system.',
      16:'Для достижения цели решаются четыре задачи: установить границы уже проверенных компонентов; формализовать условия применимости действия и изменения его оснований; реализовать согласование с исполнителем и определить точную область гарантии; провести сравнительную проверку механизма на действующей локальной службе и пассивную проверку совместимости с выходами оценивателя. Соответствие задач, результатов и доказательств приведено в разделе 8. Программа проверки полного контура на корпоративном стенде сохраняется как отдельный следующий этап.',
      40:'Для полного интеграционного варианта предусматривается построение гипотез и зависимостей по [3] с последующим ранжированием всего допустимого каталога алгоритмом [4]. Реализованный локальный вариант настоящей работы получает гипотезы как объявленные входы опыта; готовность живого отображения Ω → ℋ не заявляется. Пересечение двух уже выбранных одиночных действий не применяется, поскольку разные локальные предпочтения могли бы ошибочно дать пустой результат. Численный эффект PI_phase из статьи 3 этой процедурой не наследуется.',
      87:'**Положение 1. Согласованность проверяемых оснований.** Пусть все изменения фактов из R увеличивают их версии; версии не переиспользуются; каталог зависимостей полон относительно чистого детерминированного правила выбора; K и фиксация id выполняются атомарно относительно участвующих изменений. Дополнительно временные предикаты (7) должны быть истинны именно в рассматриваемой точке tс. Тогда принятое решение не использует несовпадающие версии прочитанных оснований, а проверяемые условия Ψ и Budget выполнены в состоянии координатора в этой точке. Атомарность записей сама по себе дополнительной временной предпосылки не устанавливает.',
      93:'Сравнение версий требует O(|R|) операций при индексированном доступе. Проверка условий добавляет затраты соответствующих предикатов; повторный запуск Select₄ сохраняет собственную сложность [4]. В локальном прототипе R полон относительно принятого контракта, но не заявляется минимальным: читаются условия всех кандидатов. Полное время операции включает получение снимка, проверку и ранжирование; интервал от последнего измерения времени до изменения привязки является только частью этих затрат. Проверка локального интервала не заменяет измерения задержек распределённого стенда.',
      117:'В диагностическом адаптере Lab02 → Lab03, проверенном на исходной ревизии [12], не объявлена готовность к автоматическому защитному действию. Сохраняются признаки отсутствия принятого вероятностного входа и запрета автоматического назначения. Диагностические a₀ на 3 600 тактах подтверждают прохождение данных и правила удержания; они не устанавливают полезность активного замкнутого управления [2, 12]. Новый адаптер настоящей работы также сохраняет эти семантические ограничения; его отдельная проверка приведена в подразделе 6.8.',
      120:'Аудит определил границы готовых компонентов и состав недостающего согласования. На этой основе реализован локальный прототип, описанный далее. Он использует исходный Select₄ и общий механизм публикации относящихся фактов; живой переход от событий оценивателя к подтверждённым ресурсным гипотезам остаётся отдельной интеграционной задачей. Экспериментальные единицы разных лабораторий сохраняют собственные знаменатели.',
      121:'7. Протокол проверки полного контура на корпоративном стенде',
      127:'Прежде всего регистрируются число назначенных возможностей вмешательства M, число активных решений, фиксаций и подтверждённых постусловий. Ошибочный допуск определяется по полному критерию K; отдельно различаются ложные собственные условия D(a), расхождения R или J и недостаточный текущий бюджет. Завершение последней заявки само по себе этого определения не заменяет. Пусть Nз — число ошибочных допусков, Nи — число подтверждённых исполнений. Для заранее определённых возможностей M>0:',
      140:'В статье 2 уже использовалась сегментированная среда EVE-NG и проверялась полнота записей [2, с. 9–11]. Следующий этап заключается в подключении реализованного локального интерфейса к этим существующим компонентам, завершении подтверждаемого отображения Ω → ℋ и проверке сохранения областей применимости. Для распределённого выполнения отдельно устанавливаются границы часов, задержки доставки и принадлежность заявок; общая временная шкала одного компьютера этого не доказывает.',
      142:'Передача метода для внешних испытаний требует воспроизводимой цепочки свидетельств: конфигурация и версии, исходные журналы, решение, команда, постусловие, конечный исход и штатное обслуживание. Контрольные суммы связывают файлы с выпуском, но не заменяют независимость регистрации и проверку содержания. Выполненная локальная серия подтверждает работу механизма в объявленной области; испытания полного контура и результат внедрения ею не заменяются.',
      144:'Таблица 7 — Соответствие задач, результатов и доказательств',
      146:'Самостоятельный результат настоящей редакции — формальная спецификация согласования разнородных оснований, её локальная реализация и сравнительная физическая проверка момента применения. Предварительно рассчитанное действие оказалось недостаточно обоснованным после специально введённых изменений задачи, прогноза, бюджета или временного контекста конкурента. Полная повторная проверка отклонила эти записи и сохранила возможность исполнения в двух допустимых условиях. Новая серия не включает как новые наблюдения прежние физические сеансы статей 1–4.',
      147:'Рукопись имеет статус рабочей методической и экспериментальной редакции с завершённой локальной проверкой механизма. Полный протокол ещё не проверен отдельной серией с живым выходом оценивателя, подтверждённым отображением ресурсных гипотез, удалённым исполнением и независимым конечным исходом. Отзыв решения не приравнивается к предотвращённой атаке, а совпадение качества штатного обслуживания в локальной серии не является вероятностной гарантией SLA.',
      151:'Связь с четырьмя предшествующими работами проверена по рукописям и исходным материалам. В реализации сохранён точный алгоритм Select₄; новый адаптер оставил 96/96 архивных неоднозначных выходов с q0 в режиме удержания. Активность локального опыта обеспечивалась отдельно объявленными входами, поэтому его положительные результаты не выдаются за результат распознавания атаки.',
      152:'В новой серии из 144 эпизодов показано, что повторная согласованная проверка устраняет применение старого решения в четырёх заданных условиях изменения оснований и сохраняет исполнение в двух допустимых условиях. Фактическое изменение сервисной привязки подтверждено независимыми HTTP-пробами; все 2 880 назначенных штатных операций учтены. Полученный результат относится к корректности локального допуска. Для вывода о конечной защитной эффективности предусмотрена отдельная проверка полного контура на существующем корпоративном стенде.',
      166:'Электронное приложение: закреплённые план и исходники локального прототипа, первая основная серия из 144 эпизодов, независимый пересчёт, пассивная проверка 96 архивных выходов и контрольные суммы. Материалы прежнего аудита сохранены в приложении v0.6. Новая физическая серия полного контура с живым оценивателем и конечным исходом атаки пока не выполнена.'
    }
    # These outcome paragraphs are intentionally allowed only after the actual
    # primary results and independent reconstruction satisfy this exact pattern.
    assert f['primary_episodes']==144 and f['independent_checks_ok']
    assert f['case_pattern_verified'], 'Do not publish expected counts as actual results'
    for idx,new in substitutions.items():
        p=old[idx]
        assert not p._p.xpath('.//m:oMath | .//w:drawing'), (idx,'structured content')
        put_runs(p,new)
    new_sections=(root/'new_sections.md').read_text()
    for key,value in f['replacement_tokens'].items():new_sections=new_sections.replace('{{'+key+'}}',value)
    assert '{{' not in new_sections, 'unfilled measurement token'
    insert_blocks(doc,old[121],new_sections,root)
    table=doc.tables[-1] if False else None
    # Original task-to-result table remains identified by its unique header.
    table=next(t for t in doc.tables if t.cell(0,0).text=='Задача' and len(t.rows)==5)
    task_rows=[
      ['Установить границы компонентов','Сопоставлены статьи 1–4 и исходные интерфейсы; прежние серии отделены от новых [1–4, 12]','Численная эффективность совместной работы полного контура'],
      ['Формализовать основания действия','Заданы D(a), полный R, временное J и правило K; доказаны условные положения 1–2','Полнота любого внешнего каталога и истинность скрытого состояния'],
      ['Реализовать согласование с исполнителем','Создан локальный координатор с точным Select₄; 31 проверка программных контрактов; постусловие отделено от допуска [13]','Долговечность реестра после сбоя и атомарность удалённого исполнения'],
      ['Экспериментально проверить механизм и совместимость','144 новых локальных эпизода, 72 пары, 2 880 операций; отдельно 96/96 архивных выходов с q0 сохранены в HOLD [13]','Живой переход Ω → ℋ, конечный исход атаки и перенос на корпоративный стенд'],
    ]
    for ri,row in enumerate(task_rows,1):
        for ci,s in enumerate(row):set_cell(table.cell(ri,ci),s)
    bib=f"[13] Джабиа Нзи Жан Максим. Локальная проверка согласованного выполнения мутации: план, исходники и первичные результаты статьи 5. Регистрация {f['registration_commit']}; результаты {f['results_commit']}. 2026. URL: https://github.com/jjjeanmax/adaptive-mutation/tree/{f['results_commit']}/experiments/article5-coordination-lab-v05. Дата проверки: 14.12.2026."
    p=doc.add_paragraph()
    if old[165]._p.pPr is not None:p._p.insert(0,copy.deepcopy(old[165]._p.pPr))
    put_runs(p,bib)
    for r in p.runs:
        if old[165].runs and old[165].runs[0]._r.rPr is not None:
            r._r.insert(0,copy.deepcopy(old[165].runs[0]._r.rPr))
    old[166]._p.addprevious(p._p)
    doc.core_properties.version='0.7'
    doc.core_properties.subject='Локальная экспериментальная проверка согласования оснований мутации'
    doc.core_properties.comments='144 assigned local episodes; declared engineering inputs; no claim of terminal attack prevention.'
    output=root/'article5_v0.7.docx';doc.save(output)
    # Keep a complete editable manuscript source, not a supplement-only extract.
    mapping={original_texts[k]:v for k,v in substitutions.items()}
    out=[]
    for line in md.splitlines():
        clean=line.replace('**','')
        if clean.startswith('@version '):clean=clean[9:]
        elif clean.startswith('@caption '):clean=clean[9:]
        elif clean.startswith('# '):clean=clean[2:]
        elif clean.startswith('## '):clean=clean[3:]
        if clean in mapping:
            val=mapping[clean]
            prefix='@version ' if line.startswith('@version ') else '@caption ' if line.startswith('@caption ') else '## ' if line.startswith('## ') else '# ' if line.startswith('# ') else ''
            if clean==original_texts[121]:out.append(new_sections.rstrip())
            out.append(prefix+val)
        else:out.append(line)
    md='\n'.join(out)+'\n'
    # Update the last table's rows without touching earlier tables.
    start=md.index('@caption Таблица 7')
    end=md.index('\n\n',md.index('| --- |',start))
    header='@caption Таблица 7 — Соответствие задач, результатов и доказательств\n| Задача | Полученный результат в этой редакции | Что ещё не установлено |\n| --- | --- | --- |\n'
    replacement=header+'\n'.join('| '+' | '.join(row)+' |' for row in task_rows)
    md=md[:start]+replacement+md[end:]
    md=md.replace('\n@supplement ', '\n'+bib+'\n\n@supplement ',1)
    # The supplement line is a custom directive, so its prefix needs special handling.
    md=re.sub(r'^@supplement .*$', '@supplement '+substitutions[166], md, flags=re.M)
    (root/'article5_v0.7.md').write_text(md)
    import zipfile
    from lxml import etree
    ns={'m':'http://schemas.openxmlformats.org/officeDocument/2006/math','w':'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
    with zipfile.ZipFile(output) as z: x=etree.fromstring(z.read('word/document.xml'))
    check={'paragraphs':len(doc.paragraphs),'tables':len(doc.tables),'native_math_objects':len(x.xpath('//m:oMath',namespaces=ns)),
           'images':len(x.xpath('//w:drawing',namespaces=ns)),'source_words':len(md.split()),'unfinished_tokens':bool(re.search(r'\{\{|TODO|PLACEHOLDER',md))}
    assert check['native_math_objects']>=12 and check['images']==4 and not check['unfinished_tokens'],check
    (root/'document_structure_check.json').write_text(json.dumps(check,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(check,ensure_ascii=False))


if __name__=='__main__':main()
