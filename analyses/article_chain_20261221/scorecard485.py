"""Rebuild or check the fixed December/January comparison from public aggregates."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def read(stem):
    return json.loads((HERE / (stem + ".json")).read_text("utf8"))


def need(ok):
    if not ok:
        raise ValueError("Inconsistent Lab02 paired results or status card")


def total(data, section, pattern):
    row = Counter()
    for src in ("r04", "r05"):
        row.update(data[section][src + "/" + pattern])
    return row


def build():
    dec, paired, jan = map(read, ("results369", "results485b", "results485c"))
    for d, key in [(paired, "485b"), (jan, "485c")]:
        need(d["seal"] == read("seal" + key))
    lines = ["<!-- lab02:485:start -->",
             "| Один и тот же контроль R04 и R05, без срока | 31 декабря, 369 | 2 января, 485В |",
             "|---|---:|---:|"]
    def line(label, first, second):
        lines.append(f"| {label} | {first} | {second} |")

    for plan in ("full", "4/32", "no_status"):
        for src in ("r04", "r05"):
            prefix = src + "/" + plan + "/"
            for group in ("all", "routine", "transition"):
                def counts(d, name):
                    row = d["totals"][prefix + name + "/" + group]
                    keys = "correct excluded" if d is dec else "h e"
                    return tuple(row[k] for k in ("n missing " + keys).split())
                a = counts(dec, "replicated")
                need(a == counts(paired,"replicated") == counts(jan,"legacy"))
                b = counts(jan,"joint")
                need(a[:2] == b[:2] and a[2] <= b[2] and a[3] == b[3])
                if group == "transition":
                    need(a == b)
            base = dec["blocks"][prefix + "replicated"]
            for field in ("passed", "n", "six", "pass_six"):
                need(base[field] == paired["blocks"][prefix+"replicated"][field]
                     == jan["blocks"][prefix+"legacy"][field])

        def rows(group):
            return [total(jan, "totals" if group else "blocks", plan+"/"+m+group)
                    for m in ("legacy", "joint")]

        def ratio(label, group, x, y):
            line(label, *(f"{v[x]:,}/{v[y]:,}".replace(",", " ") for v in rows(group)))
        if plan == "full":
            ratio("Верно и однозначно при полном журнале", "/all", "h", "n")
            line("Истинная фаза исключена", *(v["e"] for v in rows("/all")))
            line("Ответов с несколькими фазами",
                 *(v["n"]-v["h"]-v["e"] for v in rows("/all")))
            ratio("Верно при смене фазы", "/transition", "h", "n")
        if plan == "4/32":
            ratio("Верно при потере четырёх обращений из 32", "/all", "h", "n")
            line("Истинная фаза исключена при потерях", *(v["e"] for v in rows("/all")))
            ratio("Прошли при потерях по всем представленным фазам", "", "passed", "n")
            ratio("Из них записи со всеми шестью фазами", "", "pass_six", "six")
    live = read("results370")["monitor"]["groups"]
    data = read("results485t")["entry"]
    def fixed(mode):
        r = sum((Counter(live[f"{s}/{mode}/first/q{q}"])
                 for s in ("fast", "slow") for q in range(6)), Counter())
        return f"{r['strict']}/{r['n']}"
    def speed(mode):
        rows = [data[f"r06/event/q{q}"] for q in range(6)]
        def hits(v):
            return v[mode+"_allcost"]
        phases = sum(5*hits(v)>=4*v["n"] and 20*v["e"]<=v["n"] for v in rows)
        return f"{sum(map(hits,rows)):,}/{sum(v['n'] for v in rows):,} ({phases}/6 фаз)".replace(",", " ")
    lines += ["", f"**Срок на локальном стенде 370.** {fixed('guarded')} без потерь и "
              f"{fixed('guarded_loss')} при скрытии четырёх кодов из 32. Сопоставимой новой серии для 485В нет.",
              "", f"**Отдельная проверка скорости 485Т.** В расчёте по архиву R06 при учёте "
              f"всех затрат приёма {speed('early')} → {speed('product')}. "
              "Здесь ускорен другой алгоритм. Время выдачи 485В ещё не проверено.",
              "<!-- lab02:485:end -->"]
    return "\n".join(lines)


if __name__ == "__main__":
    result = build()
    if sys.argv[1:] == ["--print"]:
        print(result)
    else:
        need(len(sys.argv)==1)
        status = (HERE.parents[1] / "LAB02_STATUS.md").read_text("utf8")
        need(status.count(result)==1 and status.count("<!-- lab02:485:")==2)
        print("485 fixed comparison agrees with the status card")
