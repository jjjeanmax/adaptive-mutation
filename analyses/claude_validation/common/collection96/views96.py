"""Представления одной записи: что получил бы защитник, если бы сообщение реестра пришло вовремя, поздно или не пришло.

  часть 2: timely (оставлено первое сообщение реестра работ), late (второе), hidden (нет обоих);
  часть 3: none, timely, late, stale (номер и назначение прежнего поручения), wrong (в заранее назначенных парах назначения поменяны местами);
  части 1 и 4: full.
Для none, hidden, timely и late части 2 закрытые сведения не нужны. Остальные виды части 3 строит хранитель закрытой части.

После отбора номера obs_seq идут заново с единицы, поэтому пропуск ничего не выдаёт. src_seq, момент источника и обмен с контроллером
(ask, decision, config) в представление не входят. До второго сообщения late совпадает с hidden или none побайтно.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from plan96 import loss_mask

FIELDS = {"request": ("session", "service", "method", "op"), "result": ("session", "service", "status", "size", "joined", "after"),
          "key_change": ("before", "after", "service", "granted"), "receipt": ("before", "after", "service", "ok"),
          "work_start": ("session", "work", "since_ns"), "work_continue": ("session", "work", "since_ns"),
          "purpose_sign": ("session", "version", "current", "purpose")}
LOST_KINDS = {"receipt": ("receipt",), "fact": ("result", "key_change")}
VIEWS = {"registry": ("timely", "late", "hidden"), "assignment": ("none", "timely", "late", "stale", "wrong"), None: ("full",)}
OPEN_VIEWS = {"registry": ("timely", "late", "hidden"), "assignment": ("none",), None: ("full",)}      # до вскрытия; потери считаются на последнем


def sealed_signs(closed, sealed_row):
    """Содержимое признаков части 3 по закрытой части: {ref сообщения: {"turn", "timely", "stale", "wrong"}}; каждое значение: (версия, назначение).

    В остальных частях пусто."""
    if "stale" not in (sealed_row["sign"] or {}):
        return {}
    slot = {w["name"]: w["slot"] for w in sealed_row["work"]}
    out = {}
    for r in closed["journals"]["assignment"]:
        if r["event"] == "sign":
            k = slot[r["work"]]
            true = r["current"], sealed_row["purpose"][k]
            out[r["ref"]] = {"turn": r["turn"], "timely": true, "stale": (r["current"] - 1, sealed_row["sign"]["stale"][k]),
                             "wrong": (r["current"], sealed_row["purpose"][1 - k]) if sealed_row["sign"]["wrong"] else true}
    return out


def lost(events, mask, seed=None):
    """Номера obs_seq записи, потерянных при этой маске. mask: {"kind", "rate", "n"}; seed: закрытое число loss строки плана.

    Вид first случайных чисел не требует: пропала первая квитанция каждого исполнителя, то есть квитанция первого запроса с начальным ключом."""
    if mask["kind"] == "first":
        given, first = {e["after"] for e in events if e["kind"] == "key_change" and e["granted"]}, {}
        for e in events:
            if e["kind"] == "request" and e["session"] not in given:
                first.setdefault(e["session"], e["ref"])
        return {e["obs_seq"] for e in events if e["kind"] == "receipt" and e["ref"] in first.values()}
    out = loss_mask(seed, mask["kind"], mask["rate"], mask["n"], len(events))
    return {e["obs_seq"] for e in events if e["kind"] in LOST_KINDS[mask["kind"]] and out[e["obs_seq"] - 1]}


def key_receipt_lost(events, gone):
    """Потеряна ли хоть одна квитанция о смене ключа: такие записи считаются отдельной строкой."""
    return any(e["kind"] == "receipt" and e["before"] != e["after"] and e["obs_seq"] in gone for e in events)


def registry(opened):
    """Чьи сообщения различают виды этой записи: registry (часть 2), assignment (часть 3) или None (части 1 и 4)."""
    told = [e for e in opened["events"] if e["source"] in ("registry", "assignment")]
    return told[0]["source"] if any(e["source"] == "registry" or e["purpose"] == "sealed" for e in told) else None


def build(opened, signs, view, mask=None, seed=None):
    """opened: открытый журнал; signs: значение sealed_signs или None; mask и seed: потери, накладываются по прежним номерам."""
    events = opened["events"]
    kind, told = registry(opened), [e for e in events if e["source"] in ("registry", "assignment")]
    if view not in VIEWS[kind]:
        raise ValueError(f"вид {view} для этой записи не предусмотрен")
    gone = lost(events, mask, seed) if mask else set()
    turn = {}                                              # номер сообщения реестра: первое и второе по каждой работе
    for e in told:
        turn[e["ref"]] = signs[e["ref"]]["turn"] if signs else 1 + sum(e.get("work") == x.get("work") for x in told if x["obs_seq"] < e["obs_seq"])
    out = []
    for e in events:
        if e["kind"] not in FIELDS or e["obs_seq"] in gone:
            continue
        if kind and e["ref"] in turn and (view in ("none", "hidden") or turn[e["ref"]] != (2 if view == "late" else 1)):
            continue
        x = {"obs_seq": len(out) + 1, "t_ns": e["t_ns"], "kind": e["kind"], "ref": e["ref"], **{k: e[k] for k in FIELDS[e["kind"]]}}
        if e["kind"] == "receipt":
            x["returned_ns"] = e["src_ns"]                 # когда служба закончила запрос
        if kind == "assignment" and e["kind"] == "purpose_sign":
            x["version"], x["purpose"] = signs[e["ref"]]["timely" if view == "late" else view]
        out.append(x)
    return {"record": opened["record"], "view": view, "mask": mask, "sessions": opened["sessions"], "events": out}
