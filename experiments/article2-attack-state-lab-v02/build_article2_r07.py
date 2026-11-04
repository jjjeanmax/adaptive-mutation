"""Build an auditable Russian Article 2 r07 draft and scientific figures.

All current numerical results are read from reports, never transcribed by hand.
The historical handoff remains a separate, explicitly unpaired reference.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
from importlib.metadata import version
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

LAB = Path(__file__).resolve().parent
ROOT = LAB.parents[1]
TITLE = "Метод оценки состояния автономной атаки для адаптивного управления защитой информационной системы"
HISTORICAL = {
    "macro_f1": {"P1": .6144, "P2": .7844, "P3": .8063},
    "binary_recall_P2_P3": .9984, "fpr": 0.0, "coverage": .8462,
    "provenance": "Передано пользователем 2026-11-04; исходные report/dataset/hash отсутствуют",
    "status": "preliminary_unpaired_historical_reference",
}
CONTEXT_NAMES = {
    "observed_context": "Исходный контекст",
    "missing_context": "Контекст отсутствует",
    "unknown_external": "Неизвестный источник",
    "allowlist_only": "Только whitelist",
    "trusted_identity_without_ticket": "Доверенная учётная запись без заявки",
    "trusted_approved_in_scope": "Компрометация авторизованного источника",
}


def read_report(path):
    path=Path(path)
    if path.is_dir(): path=path/"report.json"
    return json.loads(path.read_text(encoding="utf-8")),path


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def number(value):
    if value is None:return "—"
    if isinstance(value,float):return f"{value:.4f}"
    return str(value)


def markdown_table(headers, rows):
    def cell(value):return number(value).replace("|","\\|").replace("\n"," ")
    return "\n".join(["| "+" | ".join(headers)+" |",
                      "| "+" | ".join("---" for _ in headers)+" |"]+
                     ["| "+" | ".join(cell(v) for v in row)+" |" for row in rows])


def write_csv(path, headers, rows):
    with Path(path).open("w",encoding="utf-8-sig",newline="") as stream:
        writer=csv.writer(stream);writer.writerow(headers);writer.writerows(rows)


def attack_link(attack_id):
    return f"[{attack_id}](https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}/)"


def link_from(article,path):
    return Path(os.path.relpath(path,article.parent)).as_posix()


def save_plot(fig,output,name):
    fig.savefig(output/f"{name}.png",dpi=220,bbox_inches="tight")
    fig.savefig(output/f"{name}.pdf",bbox_inches="tight",metadata={"CreationDate":None,"ModDate":None})
    plt.close(fig)


def model_rows(report,label):
    rows=[]
    for name in ("P1","P2","P3"):
        raw=report["models"][name]["test"]
        runtime=raw["runtime_decisions"]
        rows.append([label,name,raw["macro_f1"],runtime["state"]["macro_f1_abstention_as_miss"],
                     raw["binary"]["recall"],runtime["binary"]["recall"],
                     runtime["binary"]["fpr"],runtime["coverage"]])
    return rows


def build(args):
    baseline,bpath=read_report(args.baseline)
    candidate,cpath=read_report(args.candidate)
    external,epath=read_report(args.external)
    before,spath=read_report(args.baseline_stress)
    after,tpath=read_report(args.candidate_stress)
    independent,ipath=read_report(args.independent) if args.independent else (None,None)
    independent_stress,ispath=read_report(args.independent_stress) if args.independent_stress else (None,None)
    independent_before,ibpath=read_report(args.independent_baseline_stress) if args.independent_baseline_stress else (None,None)
    output=Path(args.output_dir).resolve();output.mkdir(parents=True,exist_ok=True)
    article=Path(args.article).resolve();article.parent.mkdir(parents=True,exist_ok=True)
    taxonomy_path=LAB/"config/behavior_taxonomy_r07.json"
    taxonomy=json.loads(taxonomy_path.read_text(encoding="utf-8"))["mappings"]
    if len(taxonomy)!=15:raise ValueError("Article Table 3 expects all 15 current behavior mappings")
    for report in (baseline,candidate,*([independent] if independent else [])):
        if set(report["models"])!={"P1","P2","P3"}:raise ValueError("incomplete model report")
        if not report.get("scenario_audit",{}).get("reference_labels_valid",False):
            raise ValueError("scenario-label audit did not confirm reference labels")
    historical_rows=[[name,value,"Неизвестен", "Неизвестен"] for name,value in HISTORICAL["macro_f1"].items()]
    model_headers=["Набор","Модель","Macro-F1 raw","Macro-F1 с отказами","Recall raw","Recall исполнения","FPR исполнения","Coverage"]
    current_rows=model_rows(baseline,"До")+model_rows(candidate,"После")
    technique_rows=[]
    for item in taxonomy:
        ids="; ".join(attack_link(x) for x in item.get("attack_ids",[])) or "Локальная метка; ID не назначен"
        conditions="; ".join(f"{attack_link(x['attack_id'])}: {x['condition']}" for x in item.get("conditional_candidates",[]))
        technique_rows.append([item["behavior"],ids,item.get("tactic", "/".join(item.get("tactic_candidates",[]))),
                               "; ".join(item["telemetry"]),conditions or item["limitation"]])
    stress_rows=[]
    stress_csv=[]
    for name in before["variants"]:
        b=before["variants"][name];c=after["variants"][name]
        stress_rows.append([CONTEXT_NAMES.get(name,name),b["binary"]["fpr"],c["binary"]["fpr"],
                            b["binary"]["recall"],c["binary"]["recall"],b["coverage"],c["coverage"]])
        for label,row in (("before",b),("after",c)):
            stress_csv.append([label,name,row["windows"],row["binary"]["benign_support"],row["binary"]["attack_support"],
                               row["binary"]["fpr"],row["binary"]["recall"],row["coverage"]])
    fixed=external["pooled_out_of_capture_fixed_threshold_0_5"]
    calibrated=external["pooled_out_of_capture_benign_calibrated"]
    holdout=next(x for x in external["folds"] if x["held_out_capture"]=="BENIGN_SOURCE_GROUP_HOLDOUT")
    external_rows=[["Порог 0.5, pooled",fixed["recall_malicious"],fixed["fpr"],fixed["macro_f1"],"Не калибруется"],
                   ["Калибровка, pooled",calibrated["recall_malicious"],calibrated["fpr"],calibrated["macro_f1"],str(external["held_out_fpr_target_met"])],
                   ["Независимые benign-источники",None,holdout["benign_calibrated"]["fpr"],None,str(holdout["benign_calibrated"]["held_out_fpr_assessment"]["target_met"])]]
    write_csv(output/"table1_historical.csv",["model","macro_f1","dataset","decision_policy"],historical_rows)
    write_csv(output/"table2_models.csv",model_headers,current_rows)
    write_csv(output/"table3_attack_mapping.csv",["behavior","attack_ids","tactic","telemetry","condition_or_limitation"],technique_rows)
    write_csv(output/"table4_context_stress.csv",["version","context","windows","benign_support","attack_support","fpr","recall","coverage"],stress_csv)
    write_csv(output/"table5_external.csv",["condition","recall","fpr","macro_f1","target_met"],external_rows)
    if independent:write_csv(output/"table6_independent.csv",model_headers,model_rows(independent,"Новый seed"))
    # Six true states and seven possible outcomes preserve the abstention column.
    fig,axes=plt.subplots(1,2,figsize=(12,4.6),constrained_layout=True)
    for ax,report,label in zip(axes,(baseline,candidate),("Before / P3","After / P3")):
        matrix=np.asarray(report["models"]["P3"]["test"]["runtime_decisions"]["state"]["confusion_matrix"])
        if matrix.shape!=(6,7):raise ValueError("expected 6 x 7 state/abstention confusion")
        scaled=matrix/np.maximum(matrix.sum(axis=1,keepdims=True),1)
        im=ax.imshow(scaled,vmin=0,vmax=1,cmap="Blues",aspect="auto")
        for (row,col),count in np.ndenumerate(matrix):
            ax.text(col,row,str(count),ha="center",va="center",fontsize=8,color="white" if scaled[row,col]>.55 else "black")
        ax.set(xticks=range(7),xticklabels=[f"q{x}" for x in range(6)]+["Abstain"],yticks=range(6),
               yticklabels=[f"q{x}" for x in range(6)],xlabel="Predicted outcome",ylabel="Reference state",title=label)
    fig.colorbar(im,ax=axes,label="Fraction within reference state",shrink=.82)
    save_plot(fig,output,"figure1_state_confusion")
    fig,axes=plt.subplots(1,2,figsize=(12,4.7),constrained_layout=True)
    names=list(before["variants"]); positions=np.arange(len(names))
    for ax,key,title in zip(axes,("fpr","recall"),("Benign false-positive rate","Attack recall")):
        for offset,report,label,color in ((-.18,before,"Before","#b65a34"),(.18,after,"After","#2a718e")):
            values=[report["variants"][name]["binary"][key] for name in names]
            ax.bar(positions+offset,values,.36,label=label,color=color)
        ax.set(xticks=positions,xticklabels=[name.replace("_","\n") for name in names],ylim=(0,1.05),title=title,ylabel="Fraction")
        ax.tick_params(axis="x",labelsize=7);ax.legend();ax.grid(axis="y",alpha=.2)
    save_plot(fig,output,"figure2_context_stress")
    fig,axes=plt.subplots(1,2,figsize=(10,4),constrained_layout=True)
    for ax,report,label in zip(axes,(baseline,candidate),("Before","After")):
        names=["P1","P2","P3"]; x=np.arange(3)
        vals=[[report["models"][n]["test"]["macro_f1"] for n in names],
              [report["models"][n]["test"]["runtime_decisions"]["state"]["macro_f1_abstention_as_miss"] for n in names],
              [report["models"][n]["test"]["runtime_decisions"]["coverage"] for n in names]]
        for offset,values,metric in zip((-.25,0,.25),vals,("Raw Macro-F1","Runtime Macro-F1","Coverage")):
            ax.bar(x+offset,values,.25,label=metric)
        ax.set(xticks=x,xticklabels=names,ylim=(0,1.08),title=label,ylabel="Fraction");ax.legend(fontsize=8);ax.grid(axis="y",alpha=.2)
    save_plot(fig,output,"figure3_models_and_coverage")
    independent_text="Дополнительный запуск на новом seed не предоставлен; обобщение на новые реализации генератора не оценено."
    if independent:
        independent_text=(f"Дополнительный запуск использует seed {independent['seed']} и новые реализации семейств. "
                          "Это проверка устойчивости к новой реализации того же генератора, а не к новой организации или реальной сети.\n\n"+
                          "Таблица 6. Дополнительный запуск на новом seed.\n\n"+markdown_table(model_headers,model_rows(independent,"Новый seed")))
        if independent_stress:
            if independent_before:
                rows=[]
                for name,row in independent_stress["variants"].items():
                    original=independent_before["variants"][name]
                    rows.append([CONTEXT_NAMES.get(name,name),original["binary"]["fpr"],row["binary"]["fpr"],
                                 original["binary"]["recall"],row["binary"]["recall"],original["coverage"],row["coverage"]])
                headers=["Контекст","FPR до","FPR после","Recall до","Recall после","Coverage до","Coverage после"]
            else:
                rows=[[CONTEXT_NAMES.get(name,name),row["binary"]["fpr"],row["binary"]["recall"],row["coverage"]]
                      for name,row in independent_stress["variants"].items()]
                headers=["Контекст","FPR","Recall","Coverage"]
            independent_text+="\n\nПроверка контекста при новом seed; метод интервенций зафиксирован до этого запуска:\n\n"+markdown_table(headers,rows)
            write_csv(output/"independent_context_stress.csv",headers,rows)
    counts=baseline["counts"]
    bp1=baseline["models"]["P1"]["test"]
    cp3=candidate["models"]["P3"]["test"]["runtime_decisions"]
    trusted=after["variants"]["trusted_approved_in_scope"]
    augmentation=candidate.get("source_context_augmentation",{})
    augmentation_note=(f"В candidate число обучающих строк изменено с {augmentation['original_training_rows']} "
                       f"до {augmentation['augmented_training_rows']}; это коррелированные представления тех же "
                       "обучающих семейств, а не дополнительные независимые наблюдения. "
                       "Дизайн интервенций выбран после разведочного анализа первого seed; поэтому этот опыт "
                       "не является полностью предварительно зарегистрированной проверкой. Дополнительный seed "
                       "используется после фиксации метода без дальнейшего подбора. ") if augmentation else ""
    source_link=lambda path:f"[{Path(path).name}]({link_from(article,Path(path).resolve())})"
    text=f"""# {TITLE}

Редакция r07. Дата подготовки: 2026-11-04. Отдельный исследовательский текст, автоматически собранный из результатов текущей Lab 2.

## Аннотация

Рассматривается метод оценки состояния автономной атаки по неоднородной телеметрии информационной системы. Метод объединяет поведенческие признаки, контекст источника, классификацию наблюдаемого поведения, вероятностную оценку состояний q0–q5 и контроль достаточности наблюдений. Проверяются три варианта P1/P2/P3. Экспериментальная часть включает контролируемую синтетическую выборку, вмешательства в контекст источников и отдельную бинарную задачу на CTU-IDSEVAL-6. Главное изменение r07 — согласование опубликованных метрик с правилами исполнения: отказ от оценки учитывается явно, а ложноположительная тревога не исчезает из анализа за счёт выбора удобной подвыборки. Полученные результаты подтверждают работоспособность реализации и выявляют ограничения переноса; производственная эффективность полного метода пока не подтверждена.

Ключевые слова: автономная атака; оценивание состояния; контекст источника; неопределённость; ATT&CK; адаптивная защита.

## 1. Постановка задачи

Работа относится к диссертационной теме «Методы и алгоритмы адаптивной защиты информационных систем от автономных атакующих агентов на основе динамической мутации инфраструктуры». Задача статьи 2 — сформировать обоснованную оценку текущего состояния наблюдаемой активности, её неопределённости и переходов. Выбор мутации, ограничения SLA и оценка действий защитника относятся к следующим лабораториям и здесь не подменяют задачу оценивания. Выход Lab 2 предназначен для Lab 3: распределение состояний, принятое состояние либо отказ, оценка уверенности, признаки поведения и доступность источников.

Практическая трудность состоит в том, что сканирование, перечисление объектов и изменение параметров встречаются как у атакующего агента, так и в штатных QA, мониторинге и тестировании безопасности. IP-адрес, whitelist или VPN не устанавливают намерение. Доверенный источник может быть скомпрометирован, а неизвестный адрес может принадлежать обычному клиенту. Поэтому контекст не должен превращаться в готовую метку атаки или в безусловное исключение из анализа.

## 2. Метод и экспериментальный протокол

P1 использует агрегаты объёма, ошибок и аутентификации. P2 добавляет признаки поведения и сессий, Source Trust Context и аномальность, профиль которой обучается только на benign-части train. P3 дополняет P2 причинными последовательностными признаками и фильтром переходов, оценённым на train. Классификация поведения многометочная: составной сценарий сохраняет несколько меток; локальное поведение не получает выдуманного ATT&CK ID. При недостаточных данных метод должен отказаться от категорического состояния, а не объявлять наиболее вероятный класс установленным фактом.

Состояния q0–q5 сохраняют определения из [исходной модели, редакция v0.9](article_v0.9.docx), раздел о состоянии автономной атаки:

| Состояние | Определение |
| --- | --- |
| q0 | Отсутствие значимых признаков атаки. |
| q1 | Внешняя разведка. |
| q2 | Попытка первоначального доступа или эксплуатации. |
| q3 | Посткомпрометационное обнаружение ресурсов и расширение возможностей. |
| q4 | Латеральное перемещение и приближение к целевым ресурсам. |
| q5 | Действия по достижению конечной цели, включая сбор, эксфильтрацию или воздействие. |

Неопределённость (unknown/отказ) является отдельным исходом оценивания, а не состоянием q0. Для q2 подтверждается наблюдаемая попытка; успешная компрометация не следует из самой метки. Для q3/q4 необходимы соответствующие внутренние наблюдения и независимый аудит результатов: одно сканирование не доказывает посткомпрометационное состояние, а соединение — латеральное перемещение. Состояния не задают обязательную линейную последовательность: допускаются самопереходы, пропуски и возвраты. Эта таблица явно раскрывает сохранённую семантику; существующая эталонная разметка и результаты синтетических опытов не изменяются.

ATT&CK tactics не являются автоматическими эквивалентами состояний. Например, заданный генератором q для account_discovery или network_service_discovery является отдельной эталонной разметкой эксперимента. Это не универсальное утверждение, что любая техника Discovery соответствует одной фазе атаки. Одних внешних HTTP-запросов недостаточно для доказательства бокового перемещения.

Исходный контрольный запуск содержит {counts['records']} окон, {counts['families']} семейств и {counts['scenarios']} сценариев. Семейства целиком разделены на train/validation/test: {counts['split_families']['train']}/{counts['split_families']['validation']}/{counts['split_families']['test']}. Окна одного семейства не попадают в разные части. Пороги тревоги и отказа фиксируются по validation, тестовые метки не используются для их подбора. Усиленный вариант получает вариации контекста только внутри обучающих семейств. {augmentation_note}Ни смена seed, ни семейства одного генератора не образуют полевого исследования.

Для неизвестных, отсутствующих и разрешённых источников сохраняются одинаковые наблюдения и эталонные метки. Проверяются исходный контекст, отсутствие enrichment, неизвестный внешний источник, whitelist без подтверждения полномочий, доверенная идентичность без заявки и компрометация авторизованного источника. В последнем случае действительная заявка и допустимый scope намеренно не изменяют эталон вредоносного действия. Если benign-тест и атака дают полностью одинаковые наблюдения и контекст, их намерение неидентифицируемо данным набором признаков; это ограничение наблюдаемости, а не основание менять эталон после получения ответа.

## 3. Сохранённая предварительная база

Таблица 1. Исторические значения, переданные при продолжении проекта.

{markdown_table(['Модель','Macro-F1','Исходный dataset/hash','Политика отказов'],historical_rows)}

В той же записи указаны binary recall P2/P3 = {HISTORICAL['binary_recall_P2_P3']}, FPR = {HISTORICAL['fpr']}, coverage = 84,62%. Исходный отчёт, хеш набора и детали агрегации этой записи недоступны. Значения сохраняются как предварительные; они не заменены новыми числами и не используются для парного статистического сравнения. Более высокий показатель текущего генератора не отменяет прежнее ограничение: преимущество P3 над P2 на исторических данных не считается подтверждённым.

## 4. Согласование оценивания и исполнения

Обнаружено, что прежний отчёт вычислял binary recall до применения uncertainty, тогда как runtime разрешал тревогу только для accepted-окон. Для контрольного P1 raw recall равен {number(bp1['binary']['recall'])}, но coverage равен {number(bp1['runtime_decisions']['coverage'])}: такое число recall не характеризует фактически выдаваемые тревоги. Теперь сохраняются обе политики. Отказ от состояния отображается отдельным столбцом confusion matrix; при Macro-F1 с отказами он является пропуском истинного класса. Binary recall исполнения учитывает все истинные атакующие окна; отказ не получает зачёт как правильное benign-решение. При этом отсутствие тревоги и утверждение benign остаются разными выходами.

Таблица 2. Контрольный и усиленный варианты; числа в долях, не процентах.

{markdown_table(model_headers,current_rows)}

![Матрицы состояний с отдельным исходом отказа]({link_from(article,output/'figure1_state_confusion.png')})

Рисунок 1. P3, 6 эталонных состояний × 7 исходов. Цвет нормирован внутри истинного состояния, числа обозначают количество окон.

![Показатели моделей и доля принятых оценок]({link_from(article,output/'figure3_models_and_coverage.png')})

Рисунок 2. Raw Macro-F1, Macro-F1 с учётом отказов и coverage. Для усиленного P3 recall исполнения = {number(cp3['binary']['recall'])}, FPR = {number(cp3['binary']['fpr'])}, coverage = {number(cp3['coverage'])}. Эти числа относятся только к указанному контролируемому запуску.

## 5. Сопоставление поведения с MITRE ATT&CK

Таблица 3. Полное сохранённое сопоставление 15 поведений. ATT&CK задаёт таксономию, а не обучающую телеметрию или доказательство успешной компрометации. Ссылки ведут к первичным описаниям техник.

{markdown_table(['Поведение','ATT&CK','Тактика / кандидаты','Телеметрия','Условие / ограничение'],technique_rows)}

В частности, внешний поток сам по себе не доказывает T1041: необходимы признаки передачи через установленный C2-канал и корреляция процесса/канала. API enumeration, IDOR и fuzzing остаются локальными метками, пока дополнительные наблюдения не подтверждают конкретную технику. Для калибровки каждого поведения отрицательные примеры включают все validation-окна без этого поведения, в том числе другие атаки; термин «negative» здесь не тождествен «benign».

## 6. Устойчивость к контексту источника

Таблица 4. P3 при неизменных наблюдениях и эталонах; до и после усиления train. Пороги на этих тестах не переобучаются.

{markdown_table(['Контекст','FPR до','FPR после','Recall до','Recall после','Coverage до','Coverage после'],stress_rows)}

![Контекстные вмешательства]({link_from(article,output/'figure2_context_stress.png')})

Рисунок 3. Ложные тревоги на benign-окнах и обнаружение атак при шести вариантах контекста. Для компрометированного авторизованного источника recall усиленного P3 составляет {number(trusted['binary']['recall'])}, FPR — {number(trusted['binary']['fpr'])}. Это диагностирует зависимость от доверия; высокая точность исходного контекста сама по себе такую устойчивость не устанавливает. Дополнительно исправлены строгие типы флагов доверия и сохранение признака отсутствующего контекста при повторной нормализации: строка «false» не может означать выданное разрешение.

## 7. Внешняя проверка и границы применимости

CTU-IDSEVAL-6 проверяет отдельную бинарную flow-задачу. Из обучения исключаются IP, UID, имя capture, время и метки; source IP используется только для группировки. Применяется исключение целого capture, а benign-источники глобально разделяются между train, calibration и test. Окна с Background и смешанными метками исключаются с явным учётом. Одни и те же benign-test окна повторно используются в разных моделях folds; pooled windows не являются числом независимых наблюдений. Хеш архива проверяется до обработки.

Таблица 5. Внешняя бинарная задача; цель калибровки FPR = {number(external['target_calibration_fpr'])}.

{markdown_table(['Режим','Recall malicious','FPR','Macro-F1','Цель FPR достигнута'],external_rows)}

Целевой FPR на отложенных данных не достигнут: получен {number(calibrated['fpr'])} при цели {number(external['target_calibration_fpr'])}. Порог после просмотра test не корректировался. Следовательно, успешное прохождение программных тестов и малая calibration-ошибка не гарантируют перенос калибровки. Этот набор не проверяет IAM, VPN-идентичности, API-авторизацию, endpoint-состояния и полный тракт q0–q5; его результат нельзя выдавать за внешнюю валидацию P3 целиком.

{independent_text}

## 8. Корпоративный протокол дальнейшей проверки

Для следующего этапа принят корпоративный стенд EVE-NG по предоставленной пользователем архитектуре: Attacker и Legitimate users → FW/Router → DMZ Web/API → Internal Services → Test DB. Журналы FW/DMZ/internal поступают в IDS + telemetry, затем в Attack State Estimator и MTD controller; отдельный контур управления меняет конфигурацию FW/DMZ. В первом развёртывании семь VM: EXT-ATTACKER, USERS+QA, EDGE, DMZ, INTERNAL (раздельные IAM/file/DB-службы), SOC (IDS/телеметрия/оцениватель), MTD-CONTROLLER. GT остаётся отдельным процессом на host. В Lab02 политика контроллера фиксирована до опыта; адаптивный выбор мутации относится к Lab03/Lab04. [Схема и легенда](../experiments/article2-attack-state-lab-v02/deployment/eve-ng/TOPOLOGY.md) сохранены в проекте; запуск VM и реальные captures пока не подтверждены.

Следует заранее зафиксировать время окон, допустимые рассогласования часов, правила session/identity correlation, NAT и proxy, динамические адреса, происхождение разрешений и границы доступности источников. IP не включается как сырой идентификатор в модель; связь с пользователем и устройством строится по проверенным сведениям инфраструктуры. Клиентские заголовки не могут удостоверять собственную авторизацию.

В контрольные прогоны включаются обычная нагрузка, согласованные QA/scanning/fuzzing, неизвестные клиенты, потеря enrichment и компрометация доверенной учётной записи. Эталон формируется независимым журналом сценария и проверенными результатами, а не прогнозом оценивателя. Разделение по capture, источникам и времени фиксируется до обучения; отдельно проверяется перенос между средами. При отсутствии обязательной телеметрии q3/q4 помечаются как недостаточно подтверждённые. Пользовательская концептуальная схема доступна, но скриншоты работающих VM/интерфейсов и реальные captures в текущих артефактах отсутствуют; схема не объявляется доказательством выполненного опыта.

## 9. Воспроизводимость и выводы

Текст и иллюстрации собраны программой build_article2_r07.py из {source_link(bpath)}, {source_link(cpath)}, {source_link(epath)} и двух context-stress отчётов. CSV всех таблиц, PNG/PDF рисунков и publication_manifest.json содержат проверяемые источники и SHA-256. Результаты обучения сопровождаются manifest с версиями зависимостей, Git SHA, признаками незакоммиченных изменений и хешами данных/моделей. Следует хранить полный набор артефактов вместе с исходным кодом; один успешный CI не заменяет проверку научных критериев.

r07 предоставляет проверяемую реализацию оценивания, согласованные метрики отказов и выявленные условия неустойчивости. Подтверждена программная воспроизводимость указанных опытов; окончательное подтверждение метода для корпоративной информационной системы требует реальной многоканальной телеметрии и заранее зафиксированного внешнего протокола. Ни синтетическая точность, ни whitelist не заменяют такой проверки.

Источники: [CTU-IDSEVAL-6, Zenodo](https://zenodo.org/records/21027042); [MITRE ATT&CK Enterprise](https://attack.mitre.org/); первичные страницы техник приведены в таблице 3.
"""
    article.write_text(text,encoding="utf-8")
    sources={"baseline":bpath,"candidate":cpath,"external":epath,"baseline_stress":spath,"candidate_stress":tpath,
             "taxonomy":taxonomy_path,"builder":Path(__file__),"architecture":LAB/"deployment/eve-ng/TOPOLOGY.md",
             "eve_specification":LAB/"EVE_NG_BUILD_SPEC.md"}
    if ipath:sources["independent"]=ipath
    if ispath:sources["independent_stress"]=ispath
    if ibpath:sources["independent_baseline_stress"]=ibpath
    manifest={"article_title":TITLE,"date":"2026-11-04","historical_reference":HISTORICAL,
              "environment":{"python":platform.python_version(),"numpy":version("numpy"),"matplotlib":version("matplotlib")},
              "inputs":{key:{"path":Path(os.path.relpath(path.resolve(),ROOT)).as_posix(),"sha256":sha(path)} for key,path in sources.items()},
              "artifacts":{path.name:sha(path) for path in sorted(output.iterdir()) if path.is_file() and path.name!="publication_manifest.json"},
              "article_sha256":sha(article),"evidence_boundary":"synthetic method development plus external flow-only binary validation"}
    (output/"publication_manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    return {"article":str(article),"assets":str(output),"word_count":len(text.split())}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("baseline","candidate","external","baseline-stress","candidate-stress"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--independent")
    parser.add_argument("--independent-stress")
    parser.add_argument("--independent-baseline-stress")
    parser.add_argument("--output-dir",default=str(ROOT/"articles/article2_r07_assets"))
    parser.add_argument("--article",default=str(ROOT/"articles/article2_r07.md"))
    print(json.dumps(build(parser.parse_args()),ensure_ascii=False,indent=2))


if __name__=="__main__":main()
