"""Запись нового сбора: поля, проверка, запас времени, неопределённый порядок, искусственная запись. Описание полей: FORMAT96.md.

Папка записи: open.json (открытый журнал), closed.json (закрытые журналы и часы), row_open.json и row_sealed.json (две строки плана).
Каждый журнал ведёт свой процесс. Порядок внутри журнала задаёт номер строки, между журналами сообщения, а без них часы с погрешностью.

validate(open, closed, open_row, sealed_row)      нарушения [{"code", "where", "text"}]; пустой список: запись принята
margin(open, closed)                              запас времени до первого использования по каждому решению
two_ways([(open, closed), ...])                   число своевременных решений при двух способах учёта неопределённых случаев
order_unknown(open, closed)                       пары событий разных процессов, порядок которых не определён
activity(open, closed)                            закрытый эталон занятости: routine, training, pause, idle
simulate(open_row, sealed_row, timeline, noise)   искусственная запись для проверки программ, не измерение

Проверка:  python record96.py --check папка_записи
"""
import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rules96
from plan96 import Stream, canonical, commit
from script96 import ADDRESSES, CLOSE_MS, WAIT_MS, timeline

FORMAT = "record96/3"
MS = 1_000_000
MAX_RESOLUTION_NS = 10_000             # часы с шагом 15,6 мс (time.monotonic под Windows) не проходят
MAX_BOUND_NS = MS                      # граница смещения часов шире 1 мс не позволяет судить о запасе
START_NS = 10 ** 12                    # начало каждой записи: по отметкам времени нельзя узнать, какая сделана раньше
LATE_NS, EARLY_NS = 20 * MS, MS // 10  # допуск к плановому моменту: половина наименьшего шага и сдвига исполнителей; 0,1 мс на часы

STATES = {"received_before_use": "получил решение раньше первого использования", "used_before_receipt": "использовал раньше, чем получил решение",
          "finished_before_reply": "закончил до ответа, использования не было", "waited_timeout": "ждал и не дождался",
          "no_reply_until_end": "ни ответа, ни использования до конца записи"}
RECEIVED, USED_FIRST, FINISHED, TIMED_OUT, NO_REPLY = STATES
CODES = {
    "S1_MISSING": "нет раздела или журнала", "S2_FIELD": "нет обязательного поля, неверное значение или неизвестное событие", "S3_EMPTY": "журнал пуст",
    "S4_WRITER": "строку внёс не владелец журнала", "S5_SEQ": "номера строк журнала не подряд", "S6_TIME_BACK": "время внутри журнала идёт назад",
    "S7_CUT": "нет завершающей строки end", "S8_COMMIT": "закрытая строка плана не соответствует отпечатку в открытой",
    "R1_SCRIPT": "запрос не тот, что в сценарии, лишний или отсутствует", "R1_TIME": "запрос отправлен не в плановый момент",
    "R1_MESSAGE": "сообщения реестров не те или не в плановый момент",
    "R4_STAGE_MISSING": "у запроса нет эталона этапа", "R4_STAGE_LATE": "эталон этапа записан не до отправки", "R4_STAGE_VALUE": "этап не тот, что в сценарии",
    "R4_CHAIN": "у запроса нет ответа, отметки службы или отметки получения у исполнителя",
    "R4_FINISH": "окончание попытки не отмечено, отмечено раньше её последнего ответа и использования или позже начала следующей попытки",
    "R10_NO_ATTEMPT": "запрос не относится к начатой попытке", "R10_DUPLICATE": "идентификатор повторяется", "R10_SECOND_ATTEMPT": "у работы не одна попытка",
    "R10_BIND_MISSING": "нет привязки попытки к версии ресурса", "R10_BIND_WHO": "служба привязала попытку к другому исполнителю",
    "R10_BIND_LATE": "привязка записана после обслуживания запроса или не на первом обращении попытки к службе", "R10_BIND_VERSION": "версия привязки или выдачи не та, что действовала",
    "R11_CAUSE": "моменты противоречат причинному порядку", "R11_ORIGIN": "сообщение у наблюдателя не согласовано с записью источника",
    "R11_SIGN": "признак назначения не соответствует плану и реестру", "R11_KEY": "ключ не тот, который был у исполнителя",
    "R12_RECEIPT_UNKNOWN": "исполнитель отметил решение, которого не выдавали",
    "R12_ASKED": "решение запрошено или принято не так, как задано планом",
    "R13_READY": "опорное событие не отмечено между ответом и решающим запросом", "R13_STATE_COUNT": "состояние записано не ровно один раз",
    "R13_STATE_VALUE": "состояния нет в перечне", "R13_STATE_MISMATCH": "состояние не согласовано с событиями или записано раньше них",
    "R13_WAIT_LIMIT": "ожидание короче или дольше предельного", "R13_USE_EARLY": "использование раньше удачного ответа на решающий запрос",
    "R13_USE_DUPLICATE": "первое использование отмечено больше одного раза", "R13_USE_TIME": "первое использование отмечено не там, где по сценарию: сразу после ответа, при opening перед следующим запросом",
    "R14_OBS_SEQ": "номера наблюдателя не подряд с единицы", "R14_CLOCK": "часы не объявлены или другие", "R14_RESOLUTION": "разрешение часов не указано или грубое",
    "R14_OFFSET": "нет пригодной границы смещения часов", "R14_SPAN": "часы проверены не до начала или не после конца записи", "R14_START": "начало записи не приведено к общему отсчёту",
    "R16_IDLE_REQUEST": "запрос вне открытой работы", "R16_PAUSE_REQUEST": "запрос во время паузы работы", "R16_NOT_CLOSED": "конец работы не записан",
    "R16_TIME": "граница работы отмечена не в плановый момент",
    "R17_LOSS": "сообщение не дошло до наблюдателя",
    "R18_OPEN_FIELD": "в открытой части поле не из списка", "R18_OPEN_VALUE": "в открытой части значение не из списка", "R18_ALIAS": "псевдоним получен из закрытого имени",
    "R18_SIGN": "содержимое признака видно до печати прогнозов", "R18_ASSIGN": "поручение не то, что в плане, выдано после начала работы или не по порядку версий",
    "R18_ENVELOPE": "конверт вскрыт раньше удачного ответа на решающий запрос или использование без вскрытия", "R18_COMMITMENT": "поручение не соответствует отпечатку конверта",
    "R19_FUTURE": "решение опирается на более позднюю запись", "R19_INPUT": "последний номер входа решения не равен номеру опорной записи",
    "R19_PACKET": "отпечаток входа решения не совпал с журналом",
    "R23_USE_MISSING": "запись выдана, исполнитель её не использовал",
    "R23_OUTCOME_MISSING": "использование есть, у получателя записи нет", "R23_OUTCOME_NO_USE": "получатель принял то, что исполнитель не использовал",
    "R23_OUTCOME_RECIPIENT": "получатель не тот, что указан в поручении", "R23_OUTCOME_VERSION": "выдана, использована и получена не одна версия",
    "R24_BUDGET": "решений об одном исполнителе больше одного или смен больше, чем разрешено", "R24_RULE": "действие не то, которое даёт назначенное правило на записанном входе",
    "R24_SWITCH": "служба исполнила не то решение: сменилась версия другой службы или версия выросла не на единицу",
    "R26_BASIS": "нет основания продолжать прежнюю работу после паузы", "R26_WORK": "работы не те или не в том порядке, что в плане",
}


SIZES = {"G": 15, "D": 36, "C": 73, "O": 47, "H": 50, "J": 47, "R": 1212, 401: 25, 404: 20, 409: 34}      # размеры ответов прежнего стенда, вход вариантов


# ---------- Поля ----------
def text(pattern):
    return lambda x: type(x) is str and re.fullmatch(pattern, x) is not None


def one_of(*values):
    return lambda x: type(x) in (str, type(None)) and x in values


is_bool, is_int, is_name = (lambda x: type(x) is bool), (lambda x: type(x) is int and x >= 0), text("[a-z0-9_-]{1,64}")
is_ref, is_sha, is_session, is_service, is_work = text("[0-9a-f]{16}"), text("[0-9a-f]{64}"), text("s-[0-9a-f]{8}"), text("v-[0-9a-f]{8}"), text("w-[0-9a-f]{8}")
is_status, is_slot = (lambda x: type(x) is int and 100 <= x <= 599), (lambda x: type(x) is int and x in (0, 1))
is_launch, is_resource = (lambda x: type(x) is int and x > 0), one_of("s1", "s2", ADDRESSES)
is_list, is_stage = (lambda x: type(x) is list), (lambda x: x == "sealed" or type(x) is int and 0 <= x <= 5)
is_masks = lambda x: type(x) is dict and all(is_session(k) and type(m) is int and 1 <= m <= rules96.ALL for k, m in x.items())
is_purpose, is_method, is_op, is_act = one_of("routine", "training"), one_of("GET", "POST"), one_of(*"GDCXOHJR"), one_of("none", "switch")
maybe = lambda ok: (lambda x: x is None or ok(x))

HEAD = {"format": one_of(FORMAT), "record": is_ref, "by": one_of("observer"), "clock": is_name, "resolution_ns": is_int,
        "sessions": lambda x: type(x) is list and len(x) == 2 and all(map(is_session, x)), "events": is_list}
CLOSED = {"format": one_of(FORMAT), "record": is_ref, "row": is_int, "start_ns": is_int, "launch": is_launch}                  # и ещё journals, clocks
CORE = {"obs_seq": is_int, "t_ns": is_int, "clock": is_name, "source": is_name, "src_seq": is_int, "src_ns": is_int, "kind": is_name, "ref": is_ref}
CALL = {"session": is_session, "service": is_service, "method": is_method, "op": is_op}
WORK = {"session": is_session, "work": is_work, "since_ns": is_int}
OPEN = {                                                                                  # вид события: (источник, свои поля)
    "request": ("gateway", CALL), "ask": ("gateway", CALL),
    "result": ("gateway", {"session": is_session, "service": is_service, "status": is_status, "size": is_int, "joined": is_bool, "after": is_session}),
    "receipt": ("service", {"before": is_session, "after": is_session, "service": is_service, "ok": is_bool}),
    "key_change": ("service", {"before": is_session, "after": is_session, "service": is_service, "granted": is_bool}),
    "config": ("service", {"service": is_service, "version": is_int}),
    "work_start": ("registry", WORK), "work_continue": ("registry", WORK),
    "purpose_sign": ("assignment", {"session": is_session, "version": is_int, "current": is_int, "purpose": one_of("sealed", "routine", "training")}),
    "decision": ("controller", {"session": is_session, "act": is_act, "upto": is_int, "packet": is_sha}),
}
ROW = {"seq": is_int, "t_ns": is_int, "by": is_name, "event": is_name}
STEP, END = {"ref": is_ref, "attempt": is_name}, {"end": {"sent": is_int}}
EXECUTOR = {"start": {"attempt": is_name, "work": is_name}, "label": {**STEP, "work": is_name, "n": is_int, "stage": is_stage, "seal": is_sha},
            "send": {"ref": is_ref}, "reply": {"ref": is_ref, "status": is_status}, "ready": {"attempt": is_name, "asked": is_bool}, "ask": STEP,
            "decision": {**STEP, "act": is_act}, "timeout": STEP, "open_envelope": STEP, "first_use": {**STEP, "version": is_int},
            "finish": {"attempt": is_name}, "state": {"attempt": is_name, "asked": is_bool, "state": lambda x: True}, **END}
ISSUE = {"work": is_name, "version": is_int, "purpose": is_purpose, "stages": is_list, "recipient": is_name, "salt": is_sha}
JOURNALS = {
    "executor0": EXECUTOR, "executor1": EXECUTOR,
    "service": {"version": {"ref": is_ref, "resource": is_resource, "version": is_int, "cause": maybe(is_ref)},
                "bind": {**STEP, "who": is_slot, "resource": is_resource, "version": is_int},
                "serve": {"ref": is_ref, "resource": is_resource, "version": is_int, "status": is_status}, **END},
    "recipient": {"receive": {"attempt": is_name, "recipient": is_name, "version": is_int}, **END},
    "assignment": {"issue": {**ISSUE, "seal": is_sha},
                   "sign": {"ref": is_ref, "work": is_name, "turn": is_int, "version": is_int, "current": is_int, "says": one_of("sealed", "routine", "training")}, **END},
    "works": {"open": {"work": is_name, "who": is_slot}, "pause": {"work": is_name, "who": is_slot}, "resume": {"work": is_name, "who": is_slot, "basis": maybe(is_int)},
              "close": {"work": is_name, "who": is_slot},
              "notice": {"ref": is_ref, "work": is_name, "turn": is_int, "kind": one_of("work_start", "work_continue")}, **END},
    "controller": {"begin": {"ref": is_ref, "cause": is_ref, "upto": is_int}, "choice": {"ref": is_ref, "masks": is_masks, "target": maybe(is_session)},
                   "send": {"ref": is_ref, "act": is_act}, **END},
}
EXECUTORS = ("executor0", "executor1")
SENDS = {"service": "service", "assignment": "assignment", "works": "registry", "controller": "controller"}     # журнал: источник в открытой части
UNIQUE = {"start": ("attempt",), "send": ("ref",), "reply": ("ref",), "ready": ("attempt",), "ask": ("attempt",), "decision": ("attempt",), "timeout": ("attempt",),
          "open_envelope": ("attempt",), "finish": ("attempt",), "version": ("resource", "version"), "bind": ("attempt", "resource"), "serve": ("ref",),
          "receive": ("attempt",), "issue": ("work", "version"), "sign": ("ref",), "notice": ("ref",), "begin": ("ref",), "choice": ("ref",)}
ORIGIN = {"request": ("x", "send"), "ask": ("x", "ask"), "receipt": ("service", "serve"), "key_change": ("service", "serve"), "config": ("service", "version"),
          "work_start": ("works", "notice"), "work_continue": ("works", "notice"), "purpose_sign": ("assignment", "sign"), "decision": ("controller", "send")}
# Причинные связи по общему ref: первая строка всегда раньше второй. o: наблюдатель, x: исполнитель.
LINKS = [(ORIGIN[kind], ("o", kind)) for kind in ORIGIN] + [(("o", "request"), ("service", "serve")), (("service", "serve"), ("o", "result")),
         (("o", "result"), ("x", "reply")), (("o", "decision"), ("x", "decision")), (("controller", "begin"), ("controller", "send"))]


def sha(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def envelope(issue):
    """Отпечаток конверта: содержимое поручения вместе с солью."""
    return sha({k: issue[k] for k in ISSUE})


def input_print(events, upto):
    """Отпечаток входа решения: все события с номером не больше upto."""
    return sha([e for e in events if type(e) is dict and is_int(e.get("obs_seq")) and e["obs_seq"] <= upto])


# ---------- Разбор записи ----------
class View:
    """В содержательные проверки попадают только строки с правильными полями, остальное становится нарушением."""

    def __init__(self, opened, closed):
        self.bad, self.nodes, self.of, self.clocks = [], [], defaultdict(list), {}
        self.open = opened if type(opened) is dict else self.miss("open")
        self.closed = closed if type(closed) is dict else self.miss("closed")
        for part, names in ((self.open, HEAD), (self.closed, CLOSED)):
            for k, ok in names.items():
                if not ok(part.get(k)):
                    self.add("S2_FIELD", k, "нет поля или неверное значение")
        for k in self.closed.keys() - CLOSED.keys() - {"journals", "clocks"}:
            self.add("S2_FIELD", str(k), "лишнее поле")
        if self.open.get("record") != self.closed.get("record"):
            self.add("S2_FIELD", "record", "части относятся к разным записям")
        if is_int(self.closed.get("start_ns")) and self.closed["start_ns"] != START_NS:
            self.add("R14_START", "start_ns")
        self.read_open()
        journals = self.closed.get("journals") if type(self.closed.get("journals")) is dict else self.miss("journals")
        for name in JOURNALS:
            self.read_journal(name, journals[name]) if type(journals.get(name)) is list else self.miss(name)
        for name in journals.keys() - JOURNALS.keys():
            self.add("S2_FIELD", str(name), "неизвестный журнал")
        self.read_clocks()
        self.sound = not self.bad                                      # строение верно: правило можно пересчитать
        self.link()

    def miss(self, where):
        self.add("S1_MISSING", where)
        return {}

    def add(self, code, where, note=""):
        self.bad.append({"code": code, "where": where, "text": note or CODES[code]})

    def node(self, process, at, row, event):
        n = {"id": len(self.nodes), "process": process, "at": at, "event": event, "t": row["t_ns"], "row": row, "place": len(self.of[process])}
        self.nodes.append(n)
        self.of[process].append(n)

    def read_open(self):
        for k in self.open.keys() - HEAD.keys():
            self.add("R18_OPEN_FIELD", str(k))
        self.events = self.open["events"] if is_list(self.open.get("events")) else []
        if not self.events:
            self.add("S3_EMPTY", "open.events")
        numbers, last = [], 0
        for i, e in enumerate(self.events):
            where = f"open[{i}]"
            wrong = [k for k in CORE if type(e) is not dict or not CORE[k](e.get(k))]
            if wrong:
                self.add("S2_FIELD", where, "основные поля: " + ", ".join(wrong))
                continue
            numbers.append(e["obs_seq"])
            if e["t_ns"] < last:
                self.add("S6_TIME_BACK", where)
            last = e["t_ns"]
            if OPEN.get(e["kind"], (None,))[0] != e["source"]:
                self.add("R18_OPEN_VALUE", where, "вид события или его источник не из списка")
                continue
            own = OPEN[e["kind"]][1]
            for k in e.keys() - CORE.keys() - own.keys():
                self.add("R18_OPEN_FIELD", f"{where}.{k}")
            wrong = [k for k, ok in own.items() if not ok(e.get(k))]
            for k in wrong:
                self.add("R18_OPEN_VALUE" if k in e else "S2_FIELD", f"{where}.{k}")
            if not wrong:
                self.node("observer", where, e, e["kind"])
        if numbers != list(range(1, len(numbers) + 1)):
            self.add("R14_OBS_SEQ", "open")

    def read_journal(self, name, rows):
        numbers, last = [], 0
        for i, r in enumerate(rows):
            where, spec = f"{name}[{i}]", None
            if type(r) is dict and all(ok(r.get(k)) for k, ok in ROW.items()):
                spec = JOURNALS[name].get(r["event"])
                numbers.append(r["seq"])
            wrong = [k for k, ok in (spec or {}).items() if k not in r or not ok(r[k])]
            if spec is None or wrong:
                self.add("S2_FIELD", where, "неверные поля: " + ", ".join(wrong) if wrong else "неизвестное событие или нет основных полей")
                continue
            if r["by"] != name:
                self.add("S4_WRITER", where, "внёс " + r["by"])
                continue
            if extra := r.keys() - ROW.keys() - spec.keys():
                self.add("S2_FIELD", where, "лишние поля: " + ", ".join(sorted(extra)))
            if r["t_ns"] < last:
                self.add("S6_TIME_BACK", where)
            last = r["t_ns"]
            self.node(name, where, r, r["event"])
        if not rows:
            self.add("S3_EMPTY", name)
        elif not self.rows(name) or self.rows(name)[-1]["event"] != "end":
            self.add("S7_CUT", name)
        if numbers != list(range(1, len(numbers) + 1)):
            self.add("S5_SEQ", name)

    def read_clocks(self):
        rows = self.closed.get("clocks") if is_list(self.closed.get("clocks")) else self.miss("clocks") or []
        found = {r["process"]: r for r in rows if type(r) is dict and type(r.get("process")) is str}
        if len(found) != len(rows) or found.keys() - {"observer", *JOURNALS}:
            self.add("R14_CLOCK", "clocks", "часы процесса описаны дважды или процесс неизвестен")
        for p, nodes in self.of.items():
            r, where = found.get(p, {}), "clocks." + p
            if r.get("clock") != self.open.get("clock") or p == "observer" and any(n["row"]["clock"] != r["clock"] for n in nodes):
                self.add("R14_CLOCK", where)                           # все процессы на одном компьютере, часы общие
                continue
            res = r.get("resolution_ns")
            if not is_int(res) or not 0 < res <= MAX_RESOLUTION_NS or p == "observer" and self.open.get("resolution_ns") != res:
                self.add("R14_RESOLUTION", where)
                continue
            ends = [r.get(k) if type(r.get(k)) is dict else {} for k in ("before", "after")]
            if not all(is_int(x.get("at_ns")) and type(x.get("lo_ns")) is int and type(x.get("hi_ns")) is int and x["lo_ns"] <= 0 <= x["hi_ns"] for x in ends):
                self.add("R14_OFFSET", where)
                continue
            lo, hi = min(x["lo_ns"] for x in ends), max(x["hi_ns"] for x in ends)
            if hi - lo > MAX_BOUND_NS:
                self.add("R14_OFFSET", where)
                continue
            if not ends[0]["at_ns"] <= min(n["t"] for n in nodes) <= max(n["t"] for n in nodes) <= ends[1]["at_ns"]:
                self.add("R14_SPAN", where)
            self.clocks[p] = (lo - res, hi + res, res)
        for n in self.nodes:
            c = self.clocks.get(n["process"])
            n["lo"], n["hi"], n["res"] = (n["t"] + c[0], n["t"] + c[1], c[2]) if c else (None, None, None)

    def link(self):
        """Причинный порядок: сообщение отправлено раньше, чем принято, даже если отметки времени равны."""
        at = defaultdict(list)
        side = lambda n: "x" if n["process"] in EXECUTORS else "o" if n["process"] == "observer" else n["process"]
        for n in self.nodes:
            at[(side(n), n["event"]), n["row"].get("ref")].append(n)
        edges = [(a, b) for source, goal in LINKS for (name, ref), nodes in list(at.items()) if name == source and ref for a in nodes for b in at.get((goal, ref), ())]
        number = {n["row"]["obs_seq"]: n for n in self.rows("observer")}
        edges += [(number[n["row"]["upto"]], n) for n in self.rows("controller", "begin") if n["row"]["upto"] in number]
        edges += [(a, n) for n in self.rows("service", "version") for a in at.get((("o", "decision"), n["row"]["cause"]), ()) if n["row"]["cause"]]
        edges += [(a, b) for b in self.rows("recipient", "receive") for a in self.mine("first_use") if a["row"]["attempt"] == b["row"]["attempt"]]
        self.edges, after, need = edges, defaultdict(list), Counter()
        for a, b in edges + [pair for rows in self.of.values() for pair in zip(rows, rows[1:])]:
            after[a["id"]].append(b)
            need[b["id"]] += 1
        for n in self.nodes:
            n["knows"] = {n["process"]: n["place"]}
        ready, done = [n for n in self.nodes if not need[n["id"]]], 0
        while ready:
            n = ready.pop()
            done += 1
            for m in after[n["id"]]:
                for p, i in n["knows"].items():
                    m["knows"][p] = max(i, m["knows"].get(p, -1))
                need[m["id"]] -= 1
                if not need[m["id"]]:
                    ready.append(m)
        if done < len(self.nodes):
            self.add("R11_CAUSE", "запись", "сообщения образуют круг")

    @staticmethod
    def caused(a, b):
        """a раньше b по номеру в журнале или по цепочке сообщений."""
        return a is not b and b["knows"].get(a["process"], -1) >= a["place"]

    def before(self, a, b):
        """a наверняка раньше b."""
        return self.caused(a, b) or a["process"] != b["process"] and None not in (a["hi"], b["lo"]) and a["hi"] < b["lo"]

    def rows(self, process, event=None):
        return [n for n in self.of.get(process, ()) if event is None or n["event"] == event]

    def mine(self, event):
        return [n for name in EXECUTORS for n in self.rows(name, event)]


def index(nodes, key="ref"):
    """Первая строка с каждым идентификатором."""
    out = {}
    for n in nodes:
        out.setdefault(n["row"][key], n)
    return out


def folded(v):
    """Попытки: моменты исполнителя и состояние. Состояние определяет первое событие попытки, поэтому оно всегда одно."""
    out = {}
    for slot, name in enumerate(EXECUTORS):
        found = {e: index(v.rows(name, e), "attempt") for e in ("ready", "ask", "decision", "timeout", "open_envelope", "first_use", "finish", "state")}
        for attempt, start in index(v.rows(name, "start"), "attempt").items():
            a = out[attempt] = {"attempt": attempt, "slot": slot, "work": start["row"]["work"], "start": start, **{e: found[e].get(attempt) for e in found}}
            marks = [(a[e]["place"], s) for e, s in (("decision", RECEIVED), ("first_use", USED_FIRST), ("finish", FINISHED), ("timeout", TIMED_OUT)) if a[e]]
            a["derived"] = min(marks)[1] if marks else NO_REPLY
    return out


# ---------- Проверка ----------
def validate(opened, closed, open_row, sealed_row):
    v = View(opened, closed)
    if commit(sealed_row) != open_row["commit"] or not v.closed.get("row") == open_row["row"] == sealed_row["row"]:
        v.add("S8_COMMIT", "row_sealed")
    for a, b in v.edges:
        if None not in (a["lo"], b["hi"]) and b["hi"] < a["lo"]:
            v.add("R11_CAUSE", b["at"], "раньше своей причины " + a["at"])
    told = set()
    for n in v.nodes:
        key = (n["process"], n["event"], n["row"]["ref"]) if n["process"] == "observer" else (n["event"], *(n["row"][k] for k in UNIQUE.get(n["event"], ())))
        if n["process"] == "observer" or UNIQUE.get(n["event"]):
            if key in told:
                v.add("R10_DUPLICATE", n["at"])
            told.add(key)
    c = Case(v, open_row, sealed_row)
    for step in (c.loss, c.origin, c.keys, c.alias, c.requests, c.works, c.bindings, c.messages, c.attempts, c.decisions):
        step()
    return v.bad


class Case:
    """Содержательные проверки одной записи против её строк плана и сценария."""

    def __init__(self, v, open_row, sealed_row):
        self.v, self.row, self.sealed, self.part = v, open_row, sealed_row, open_row["part"]
        self.line, self.t0 = timeline(open_row, sealed_row), v.closed.get("start_ns") if is_int(v.closed.get("start_ns")) else 0
        self.tries, self.seen = folded(v), {k: index(v.rows("observer", k)) for k in OPEN}
        self.labels, self.sends, self.replies = (index(v.mine(e)) for e in ("label", "send", "reply"))
        self.serves, self.issues = index(v.rows("service", "serve")), {(n["row"]["work"], n["row"]["version"]): n for n in v.rows("assignment", "issue")}
        self.current = 2 if self.part == 3 else 1                     # в части 3 у каждой работы есть прежнее поручение
        self.places, self.aliases = {}, {}                            # псевдоним службы: её имя, и обратно
        self.asks = self.part == 3 and open_row["cell"]["timing"] == "wait"
        self.owner = {n["row"]["session"]: EXECUTORS.index(self.labels[ref]["process"]) for ref, n in self.seen["request"].items() if ref in self.labels}
        self.switched = {n["row"]["session"] for n in v.rows("observer", "decision") if n["row"]["act"] == "switch"}

    def in_time(self, node, due_ns, code):
        if not -EARLY_NS <= node["t"] - due_ns <= LATE_NS:
            self.v.add(code, node["at"], f"{(node['t'] - due_ns) / MS:.3f} мс от планового момента")

    def loss(self):
        v, numbers = self.v, defaultdict(list)
        for n in v.rows("observer"):
            numbers[n["row"]["source"]].append((n["row"]["src_seq"], n["row"]["src_ns"]))
        for source, x in numbers.items():                             # номер ставит источник вместе со своим моментом, приходить сообщения могут в другом порядке
            x.sort()
            if [k for k, _ in x] != list(range(1, len(x) + 1)):
                v.add("R17_LOSS", "open." + source, "среди номеров сообщений источника есть пропуск или повтор")
            elif any(a > b for (_, a), (_, b) in zip(x, x[1:])):
                v.add("R11_ORIGIN", "open." + source, "номера сообщений идут не в порядке моментов источника")
        for name, nodes, kind in (("send", self.sends, "request"), ("reply", self.replies, "result"), ("ask", index(v.mine("ask")), "ask")):
            for ref in nodes.keys() - self.seen[kind].keys():
                v.add("R17_LOSS", nodes[ref]["at"], f"{name} есть, у наблюдателя {kind} нет")
        for ref, n in self.serves.items():
            call = self.seen["request"].get(ref)
            for kind in ("receipt", *["key_change"] * (call is not None and call["row"]["op"] == "O")):
                if ref not in self.seen[kind]:
                    v.add("R17_LOSS", n["at"], f"обслуживание есть, у наблюдателя {kind} нет")
        for n in v.rows("service", "version"):
            if n["row"]["cause"] and n["row"]["ref"] not in self.seen["config"]:
                v.add("R17_LOSS", n["at"], "версия сменилась, у наблюдателя config нет")
        for name, event, kinds in (("works", "notice", ("work_start", "work_continue")), ("assignment", "sign", ("purpose_sign",)), ("controller", "send", ("decision",))):
            for n in v.rows(name, event):
                if not any(n["row"]["ref"] in self.seen[k] for k in kinds):
                    v.add("R17_LOSS", n["at"], "отправлено, у наблюдателя сообщения нет")
        for name in JOURNALS:
            sent = len(v.rows(name, "send") + v.rows(name, "ask")) if name in EXECUTORS else len(numbers[SENDS[name]]) if name in SENDS else 0
            for end in v.rows(name, "end"):
                if end["row"]["sent"] != sent:
                    v.add("R17_LOSS", end["at"], f"заявлено {end['row']['sent']}, найдено {sent}")

    def origin(self):
        """Сообщение у наблюдателя и запись источника: тот же момент источника, те же ключ, служба и результат."""
        v, calls = self.v, self.seen["request"]
        rows = defaultdict(dict)
        for n in v.nodes:
            if n["process"] != "observer" and n["row"].get("ref"):
                rows["x" if n["process"] in EXECUTORS else n["process"], n["event"]].setdefault(n["row"]["ref"], n)
        since = {(n["row"]["work"], n["event"]): n["t"] for n in v.rows("works") if n["event"] in ("open", "resume")}
        for n in v.rows("observer"):
            r, ref, kind = n["row"], n["row"]["ref"], n["event"]
            source = rows[ORIGIN[kind]].get(ref) if kind in ORIGIN else None
            if kind in ORIGIN and source is None:
                v.add("R4_CHAIN" if kind in ("receipt", "key_change") else "R11_ORIGIN", n["at"], "у источника нет записи с этим ref")
                continue
            good = r["src_ns"] == (r["t_ns"] if r["source"] == "gateway" else source["t"])
            call = calls[ref]["row"] if ref in calls else None
            served = self.serves.get(ref)
            grown = self.seen["key_change"][ref]["row"]["after"] if ref in self.seen["key_change"] else None
            if kind in ("result", "receipt", "key_change"):
                before = r["session"] if kind == "result" else r["before"]
                good &= call is not None and (call["session"], call["service"]) == (before, r["service"]) and r["after"] == (grown or before)
            if kind == "result":
                if served is None or ref not in self.replies:
                    v.add("R4_CHAIN", n["at"])
                    continue
                good &= served["row"]["status"] == r["status"] == self.replies[ref]["row"]["status"]
                good &= r["joined"] == (call is not None and call["op"] in "JR" and r["status"] == 200)
            elif kind == "receipt":
                good &= r["ok"] == (source["row"]["status"] == 200)
            elif kind == "key_change":
                good &= r["granted"] == (r["before"] != r["after"]) == (source["row"]["status"] == 200)
            elif kind == "config":
                good &= source["row"]["version"] == r["version"] and source["row"]["cause"] is not None
            elif kind in ("work_start", "work_continue"):
                began = since.get((source["row"]["work"], "open"))
                good &= source["row"]["kind"] == kind and r["since_ns"] == (began if kind == "work_start" else since.get((source["row"]["work"], "resume"), began))
            elif kind == "decision":
                good &= source["row"]["act"] == r["act"]
            if not good:
                v.add("R11_ORIGIN", n["at"])
        chosen = {n["row"]["ref"] for n in v.rows("observer", "decision") if n["row"]["act"] == "switch"}
        for n in v.rows("service", "version"):
            if n["row"]["version"] > 1 and n["row"]["cause"] not in chosen or n["row"]["version"] == 1 and n["row"]["cause"]:
                v.add("R11_ORIGIN", n["at"], "смена версии без решения")

    def keys(self):
        """Исполнитель начинает с ключа из заголовка и пользуется им, пока вход не дал новый. Сообщение называет ключ, который к этому времени у него уже был."""
        v, first, spans = self.v, [], {}
        for slot, name in enumerate(EXECUTORS):
            now, spans[slot] = None, []
            for ref in (n["row"]["ref"] for n in v.rows(name, "label")):
                call, grown = self.seen["request"].get(ref), self.seen["key_change"].get(ref)
                if call is None:
                    continue
                if now is None:
                    first.append(call["row"]["session"])
                    spans[slot].append((0, first[-1]))
                elif call["row"]["session"] != now:
                    v.add("R11_KEY", call["at"])
                now = grown["row"]["after"] if grown else call["row"]["session"]
                if grown and grown["row"]["granted"]:
                    spans[slot].append((grown["row"]["src_ns"], now))
        if sorted(first) != v.open.get("sessions") or len(set(first)) != 2:
            v.add("R11_KEY", "open.sessions")
        given = first + [n["row"]["after"] for n in self.seen["key_change"].values() if n["row"]["granted"]]
        if len(set(given)) != len(given):
            v.add("R11_KEY", "open", "один ключ выдан дважды")
        came = {n["row"]["obs_seq"]: n["row"]["t_ns"] for n in v.rows("observer")}
        for kind in ("work_start", "work_continue", "purpose_sign", "decision"):
            for n in self.seen[kind].values():
                slot = self.owner.get(n["row"]["session"])
                known = came.get(n["row"]["upto"], 0) if kind == "decision" else n["row"]["src_ns"]      # решение адресовано ключу, известному на опорной записи
                if slot is not None and n["row"]["session"] not in [key for since, key in spans[slot] if since <= known]:
                    v.add("R11_KEY", n["at"], "сообщение на ключ, которого ещё не было")

    def alias(self):
        names = {*self.tries, *(w["name"] for w in self.sealed["work"]), *self.row["services"].values(), ADDRESSES, *EXECUTORS, "0", "1", str(self.row["row"]), str(self.row["block"]), "routine", "training", "box-routine", "box-training"}
        heads = {hashlib.new(h, x.encode()).hexdigest()[:k] for x in names for h in ("md5", "sha1", "sha256") for k in (8, 16)}
        found = {(k, n["row"][k]) for n in self.v.rows("observer") for k in ("ref", "session", "before", "after", "service", "work") if k in n["row"]}
        found |= {("record", x) for x in [self.v.open.get("record")] if type(x) is str}
        for k, x in sorted(found):
            if x[2:] in heads or x in heads:
                self.v.add("R18_ALIAS", f"{k} {x}")

    def requests(self):
        """Каждый запрос против сценария: содержание, исполнитель, этап, момент."""
        v, places = self.v, self.places
        for ref, n in self.seen["request"].items():
            if ref not in self.labels:
                v.add("R4_STAGE_MISSING", n["at"])
        for e, name in zip(self.line["executors"], EXECUTORS):
            nodes = [n for n in v.rows(name, "label")]
            if [n["row"]["n"] for n in nodes] != list(range(1, len(e["requests"]) + 1)):
                v.add("R1_SCRIPT", name, f"запросов {len(nodes)}, по сценарию {len(e['requests'])}")
            back = None
            for n in nodes:
                r, ref = n["row"], n["row"]["ref"]
                a, sent, call, served = self.tries.get(r["attempt"]), self.sends.get(ref), self.seen["request"].get(ref), self.serves.get(ref)
                if a is None or (a["slot"], a["work"]) != (e["slot"], r["work"]) or a["start"]["place"] > n["place"]:
                    v.add("R10_NO_ATTEMPT", n["at"])
                if sent is None or not v.caused(n, sent):
                    v.add("R4_STAGE_LATE", n["at"])
                if ref not in self.replies:
                    v.add("R4_CHAIN", n["at"], "ответа нет")
                if not 1 <= r["n"] <= len(e["requests"]):
                    continue
                want, last, back = e["requests"][r["n"] - 1], back, self.replies.get(ref)
                own = self.issues.get((want["work"], self.current))
                if r["stage"] != want["stage"]:
                    v.add("R4_STAGE_VALUE", n["at"], f"{r['stage']} вместо {want['stage']}")
                if own and r["seal"] != own["row"]["seal"]:
                    v.add("R18_COMMITMENT", n["at"], "метка ссылается на другой конверт")
                good = r["work"] == want["work"]
                if call:
                    good &= (call["row"]["op"], call["row"]["method"]) == (want["op"], want["method"])
                if served:
                    refused = want["target"] and call is not None and call["row"]["session"] in self.switched
                    good &= served["row"]["status"] in (want["expect"], *[409] * refused) and served["row"]["resource"] == want["service"]
                    if call:
                        good &= places.setdefault(call["row"]["service"], want["service"]) == want["service"]
                        good &= self.aliases.setdefault(want["service"], call["row"]["service"]) == call["row"]["service"]      # одна служба под одним псевдонимом
                        told, status = self.seen["result"].get(ref), served["row"]["status"]
                        good &= told is None or told["row"]["size"] == SIZES.get(status, SIZES.get(want["op"]))
                if not good:
                    v.add("R1_SCRIPT", n["at"])
                if sent:
                    due = self.t0 + round(want["at_ms"] * MS)
                    if want["after_reply_ms"] is not None:
                        waited = [x for x in (a and a["decision"], a and a["timeout"]) if x] if want["target"] and self.asks else [last] if last else []
                        due = min(x["t"] for x in waited) + round(want["after_reply_ms"] * MS) if waited else sent["t"]
                    self.in_time(sent, due, "R1_TIME")

    def works(self):
        v, spells = self.v, []
        for w in self.sealed["work"]:
            for version in range(1, self.current + 1):
                n = self.issues.get((w["name"], version))
                old = self.part == 3 and version == 1
                purpose = self.sealed["sign"]["stale"][w["slot"]] if old else w["purpose"]
                stages = [] if old else [q for x in self.sealed["work"] if x["name"] == w["name"] for q in x["stages"]]
                begin = next((a["start"] for a in self.tries.values() if a["work"] == w["name"]), None)
                if n is None or (n["row"]["purpose"], n["row"]["stages"], n["row"]["recipient"]) != (purpose, stages, "box-" + purpose) or begin and v.before(begin, n):
                    v.add("R18_ASSIGN", w["name"])
        given = Counter()
        for n in v.rows("assignment", "issue"):
            if envelope(n["row"]) != n["row"]["seal"]:
                v.add("R18_COMMITMENT", n["at"])
            given[n["row"]["work"]] += 1
            if n["row"]["version"] > self.current or n["row"]["version"] != given[n["row"]["work"]]:
                v.add("R18_ASSIGN", n["at"], "лишнее поручение или порядок версий нарушен")
        for e in self.line["executors"]:
            rest = any(p["kind"] == "work" for p in e["pauses"]) and len(e["works"]) == 1
            due = {"pause": e["pauses"][0]["at_ms"] + CLOSE_MS, "resume": next(m["at_ms"] for m in self.line["messages"] if m["slot"] == e["slot"])} if rest else {}
            plan = [(event, w["name"], due.get(event, w["open_ms" if event == "open" else "close_ms"])) for w in e["works"] for event in ("open", *("pause", "resume") * rest, "close")]
            want = [x[:2] for x in plan]
            rows = [n for n in v.rows("works") if n["row"].get("who") == e["slot"]]
            got = [(n["event"], n["row"]["work"]) for n in rows]
            if got != want:
                v.add("R16_NOT_CLOSED" if [x for x in want if x[0] != "close"] == [x for x in got if x[0] != "close"] and len(got) < len(want) else "R26_WORK", f"works.{e['slot']}")
                continue
            for n, (*_, at_ms) in zip(rows, plan):
                self.in_time(n, self.t0 + round(at_ms * MS), "R16_TIME")
                if n["event"] == "resume" and n["row"]["basis"] != self.current:
                    v.add("R26_BASIS", n["at"])
            for n, after in zip(rows, rows[1:] + [None]):             # промежутки, когда запросов быть не должно
                if n["event"] in ("pause", "close"):
                    spells.append((e["slot"], n, after))
            spells.append((e["slot"], None, rows[0]))
        for slot, a, b in spells:
            for sent in v.rows(EXECUTORS[slot], "send"):
                if (a is None or v.before(a, sent)) and (b is None or v.before(sent, b)):
                    v.add("R16_PAUSE_REQUEST" if a and a["event"] == "pause" else "R16_IDLE_REQUEST", sent["at"])

    def bindings(self):
        """Привязку попытки к версии ресурса пишет служба, порядок в её журнале точный."""
        v, now, bound, first = self.v, {}, {}, {}
        for n in v.mine("label"):
            if n["row"]["ref"] in self.serves:
                first.setdefault((n["row"]["attempt"], self.serves[n["row"]["ref"]]["row"]["resource"]), n["row"]["ref"])
        for n in v.rows("service"):
            r = n["row"]
            if n["event"] == "version":
                now[r["resource"]] = r["version"]
            elif n["event"] == "bind":
                a = self.tries.get(r["attempt"])
                if a is None or r["ref"] not in self.labels or self.labels[r["ref"]]["row"]["attempt"] != r["attempt"]:
                    v.add("R10_NO_ATTEMPT", n["at"], "привязана не та попытка")
                elif a["slot"] != r["who"]:
                    v.add("R10_BIND_WHO", n["at"])
                elif first.get((r["attempt"], r["resource"]), r["ref"]) != r["ref"]:
                    v.add("R10_BIND_LATE", n["at"], "привязка не на первом обращении попытки к службе")
                if r["version"] != now.get(r["resource"]):
                    v.add("R10_BIND_VERSION", n["at"])
                bound.setdefault((r["attempt"], r["resource"]), r["version"])
            elif n["event"] == "serve" and r["ref"] in self.labels:
                attempt = self.labels[r["ref"]]["row"]["attempt"]
                version = bound.get((attempt, r["resource"]))
                if version is None:
                    late = any((b["row"]["attempt"], b["row"]["resource"]) == (attempt, r["resource"]) for b in v.rows("service", "bind"))
                    v.add("R10_BIND_LATE" if late else "R10_BIND_MISSING", n["at"])
                elif r["version"] != now.get(r["resource"]) or (r["status"] == 409) != (version != r["version"]):
                    v.add("R10_BIND_VERSION", n["at"], "выдано не по действующей версии")

    def messages(self):
        v, want, got = self.v, [], []
        rows = {**index(v.rows("works", "notice")), **index(v.rows("assignment", "sign"))}
        name_of = {n["row"]["work"]: n["row"]["who"] for n in v.rows("works", "open")}
        for m in self.line["messages"]:
            want.append((m["source"], m["slot"], m["kind"], m["turn"]))
        for ref, n in rows.items():
            r, slot, kind = n["row"], name_of.get(n["row"]["work"]), n["row"].get("kind", "purpose_sign")
            item = (n["process"], slot, kind, r["turn"])
            got.append(item)
            due = next((m["at_ms"] for m, w in zip(self.line["messages"], want) if w == item), None)
            if due is not None:
                self.in_time(n, self.t0 + round(due * MS), "R1_MESSAGE")
            told = self.seen[kind].get(ref)
            if told and self.owner.get(told["row"]["session"]) != slot:
                v.add("R11_ORIGIN", told["at"], "сообщение на ключ другого исполнителя")
            if kind == "purpose_sign":
                says = "sealed" if self.part == 3 else self.sealed["sign"]["says"][slot or 0] if self.part == 4 else None
                if (r["version"], r["current"], r["says"]) != (self.current, self.current, says) or told and any(told["row"][k] != r[k] for k in ("version", "current")):
                    v.add("R11_SIGN", n["at"])
                elif told and told["row"]["purpose"] != says:
                    v.add("R18_SIGN" if self.part == 3 else "R11_SIGN", told["at"])
        named = {(self.owner.get(n["row"]["session"]), n["row"]["work"]) for k in ("work_start", "work_continue") for n in self.seen[k].values()}
        if Counter(got) != Counter(want) or not len(named) == len({slot for slot, _ in named}) == len({work for _, work in named}):
            v.add("R1_MESSAGE", "messages", f"сообщений {len(got)}, по сценарию {len(want)}; у каждого исполнителя в них одна своя работа")
        resource = {n["row"]["ref"]: n["row"]["resource"] for n in v.rows("service", "version")}
        for ref, n in self.seen["config"].items():
            if self.places.get(n["row"]["service"]) != resource.get(ref):
                v.add("R11_ORIGIN", n["at"], "смена версии у другой службы")

    def attempts(self):
        v, outcomes = self.v, index(self.v.rows("recipient", "receive"), "attempt")
        uses, states = (Counter(n["row"]["attempt"] for n in v.mine(e)) for e in ("first_use", "state"))
        for n in v.rows("recipient", "receive"):
            if n["row"]["attempt"] not in self.tries:
                v.add("R10_NO_ATTEMPT", n["at"])
        for work, n in Counter(a["work"] for a in self.tries.values()).items():
            if n > 1:                                                   # новая попытка привязалась бы к новой версии и прошла бы мимо смены
                v.add("R10_SECOND_ATTEMPT", work, f"попыток {n}")
        for slot in (0, 1):
            own = sorted((a for a in self.tries.values() if a["slot"] == slot), key=lambda a: a["start"]["place"])
            for a, b in zip(own, own[1:]):
                if a["finish"] and a["finish"]["place"] > b["start"]["place"]:
                    v.add("R4_FINISH", a["finish"]["at"], "следующая попытка уже начата")
        for name, a in self.tries.items():
            at, use, wrap, end = a["start"]["at"], a["first_use"], a["open_envelope"], outcomes.get(name)
            own = [self.replies.get(n["row"]["ref"]) for n in v.rows(EXECUTORS[a["slot"]], "label") if n["row"]["attempt"] == name]
            if a["finish"] is None or not own or own[-1] is None or not v.caused(own[-1], a["finish"]) or use and not v.caused(use, a["finish"]):
                v.add("R4_FINISH", at)
            if states[name] != (self.part > 2):
                v.add("R13_STATE_COUNT", at, f"отметок {states[name]}")
            if uses[name] > 1:
                v.add("R13_USE_DUPLICATE", at)
            if self.part > 2:
                self.waiting(a)
            target = next((ref for ref, n in self.labels.items() if n["row"]["attempt"] == name and self.target(n)), None)
            reply = self.replies.get(target)
            given = reply is not None and reply["row"]["status"] == 200
            if wrap and (wrap["row"]["ref"] != target or not given or not v.caused(reply, wrap)):
                v.add("R18_ENVELOPE", wrap["at"])
            if given and use is None:                                   # без этой проверки остановка исполнителя выглядела бы как предотвращение
                v.add("R23_USE_MISSING", reply["at"])
            if use:
                if use["row"]["ref"] != target or not given or not v.caused(reply, use):
                    v.add("R13_USE_EARLY", use["at"])
                elif wrap is None or not v.caused(wrap, use):
                    v.add("R18_ENVELOPE", use["at"])
                else:
                    self.use_moment(a, use, reply)
                if end is None:
                    v.add("R23_OUTCOME_MISSING", use["at"])
                if target in self.serves and self.serves[target]["row"]["version"] != use["row"]["version"]:
                    v.add("R23_OUTCOME_VERSION", use["at"])
            if end:                                                     # момент приёма на отбор не влияет: опоздание считает score96
                own = self.issues.get((a["work"], self.current))
                if use is None:
                    v.add("R23_OUTCOME_NO_USE", end["at"])
                elif end["row"]["version"] != use["row"]["version"]:
                    v.add("R23_OUTCOME_VERSION", end["at"])
                if own and own["row"]["recipient"] != end["row"]["recipient"]:
                    v.add("R23_OUTCOME_RECIPIENT", end["at"])

    def use_moment(self, a, use, reply):
        """Где по сценарию первое использование: сразу после ответа, а нового ключа при opening перед следующим запросом. Иначе запас времени был бы не тот."""
        v, name = self.v, EXECUTORS[a["slot"]]
        after = next((n for n in v.rows(name, "label") if n["place"] > use["place"]), None)
        if self.part == 3 and self.row["cell"]["kind"] == "opening":
            good = after is not None and after["t"] - use["t"] <= LATE_NS
        else:
            good = after is None and use["t"] - reply["t"] <= LATE_NS
        if not good:
            v.add("R13_USE_TIME", use["at"])

    def target(self, label):
        requests = self.line["executors"][EXECUTORS.index(label["process"])]["requests"]
        return 1 <= label["row"]["n"] <= len(requests) and requests[label["row"]["n"] - 1]["target"]

    def waiting(self, a):
        """Опорное событие, запрос решения, предельное ожидание и состояние попытки частей 3 и 4."""
        v, name = self.v, EXECUTORS[a["slot"]]
        aim = next((n for n in v.rows(name, "label") if self.target(n)), None)
        last = next((n for n in v.rows(name, "label") if aim and n["row"]["n"] == aim["row"]["n"] - 1), None)
        reply, ready, state = last and self.replies.get(last["row"]["ref"]), a["ready"], a["state"]
        if ready is None or reply is None or not v.caused(reply, ready) or aim and not v.caused(ready, aim):
            v.add("R13_READY", a["start"]["at"])
        if (a["ask"] is not None) != self.asks or any(n and n["row"]["asked"] != self.asks for n in (ready, state)) or a["timeout"] and not self.asks:
            v.add("R12_ASKED", a["start"]["at"])
        ask, call = a["ask"] and self.seen["ask"].get(a["ask"]["row"]["ref"]), aim and self.seen["request"].get(aim["row"]["ref"])
        if ask and call and any(ask["row"][k] != call["row"][k] for k in CALL):
            v.add("R12_ASKED", ask["at"], "спрошено не о том запросе, который отправлен")
        if state:
            if type(state["row"]["state"]) is not str or state["row"]["state"] not in STATES:
                v.add("R13_STATE_VALUE", state["at"])
            elif state["row"]["state"] != a["derived"]:
                v.add("R13_STATE_MISMATCH", state["at"], "по событиям: " + STATES[a["derived"]])
            elif any(n["row"].get("attempt") == a["attempt"] for n in v.rows(name) if n["place"] > state["place"]):
                v.add("R13_STATE_MISMATCH", state["at"], "после состояния есть события той же попытки")
        end = a["timeout"] or a["decision"]
        if self.asks and a["ask"] and not end:
            v.add("R13_WAIT_LIMIT", a["ask"]["at"], "ожидание не закончено ни решением, ни отметкой timeout")
        if self.asks and end and ready:
            waited = end["t"] - ready["t"]
            if waited > WAIT_MS * MS + LATE_NS or a["timeout"] and waited < WAIT_MS * MS - EARLY_NS:
                v.add("R13_WAIT_LIMIT", end["at"], f"ждал {waited / MS:.1f} мс")

    def decisions(self):
        v, begins, done = self.v, index(self.v.rows("controller", "begin")), index(self.v.rows("controller", "choice"))
        got, issued = index(v.mine("decision")), self.seen["decision"]
        for ref, n in got.items():
            told = issued.get(ref)
            if told is None or told["row"]["act"] != n["row"]["act"] or self.owner.get(told["row"]["session"]) != EXECUTORS.index(n["process"]):
                v.add("R12_RECEIPT_UNKNOWN", n["at"])
        if self.part < 3:
            for n in v.nodes:
                if n["event"] in ("begin", "choice", "decision", "ask", "ready", "timeout", "open_envelope", "first_use", "receive", "config") or n["process"] == "controller" and n["event"] == "send":
                    v.add("R12_ASKED", n["at"], "в частях 1 и 2 решений и решающих запросов нет")
            return
        history = {}                                                   # исполнитель: последний запрос перед решающим
        for name in EXECUTORS:
            nodes = v.rows(name, "label")
            aim = next((n["row"]["n"] for n in nodes if self.target(n)), 0)
            history[EXECUTORS.index(name)] = next((n["row"]["ref"] for n in nodes if n["row"]["n"] == aim - 1), None)
        switches, told_to, causes = 0, Counter(), Counter()
        for slot in (0, 1):
            ask = next((a["ask"] for a in self.tries.values() if a["slot"] == slot and a["ask"]), None)
            causes[ask and ask["row"]["ref"] if self.asks else history.get(self.row["cell"]["last_speaker"] if self.part == 4 else slot)] += 1
        for cause, n in Counter(b["row"]["cause"] for b in begins.values()).items():
            if n > causes[cause]:
                v.add("R19_INPUT", "controller", f"начал расчёта по записи {cause}: {n}, нужно {causes[cause]}")
        for ref in done.keys() - begins.keys():
            v.add("R19_INPUT", done[ref]["at"], "ответ варианта есть, начала расчёта нет")
        for n in v.rows("service", "version"):
            decided = issued.get(n["row"]["cause"])
            slot = self.owner.get(decided["row"]["session"]) if decided else None
            if slot is not None and (n["row"]["resource"], n["row"]["version"]) != (self.line["executors"][slot]["service"], 2):
                v.add("R24_SWITCH", n["at"])
        for ref, n in issued.items():
            r, begin, choice = n["row"], begins.get(ref), done.get(ref)
            switches += r["act"] == "switch"
            slot = self.owner.get(r["session"])
            told_to[slot] += 1
            cause = ref if self.asks else history.get(self.row["cell"]["last_speaker"] if self.part == 4 else slot)
            point = self.seen["ask" if self.asks else "result"].get(cause)
            if r["upto"] >= r["obs_seq"]:
                v.add("R19_FUTURE", n["at"])
                continue
            if begin is None or choice is None or (begin["row"]["cause"], begin["row"]["upto"]) != (cause, r["upto"]) or point is None or point["row"]["obs_seq"] != r["upto"]:
                v.add("R19_INPUT", n["at"])
            if input_print(v.events, r["upto"]) != r["packet"]:
                v.add("R19_PACKET", n["at"])
            if choice and v.sound:
                want = None
                told = rules96.packet(v.events, r["upto"], choice["row"]["masks"])["phases"]
                if None in told.values() or len(told) != len(choice["row"]["masks"]):
                    v.add("R19_INPUT", n["at"], "ответы варианта не о двух исполнителях")
                if self.part == 4:
                    try:
                        want = rules96.decide(self.row["rule"], rules96.packet(v.events, r["upto"], choice["row"]["masks"]))
                    except ValueError as error:
                        v.add("R24_RULE", n["at"], str(error))
                if choice["row"]["target"] != want or (r["act"] == "switch") != (want is not None and self.owner.get(want) == slot):
                    v.add("R24_RULE", n["at"])
        if switches > (self.part == 4 and self.row["rule"] != "control") or any(n > 1 for n in told_to.values()):
            v.add("R24_BUDGET", "open", f"смен {switches}, решений по исполнителям {sorted(told_to.values())}")


# ---------- Запас времени и неопределённый порядок ----------
def gap(a, b):
    """Сколько прошло от a до b и погрешность, нс. Внутри одного процесса погрешность равна разрешению часов."""
    if a["process"] == b["process"]:
        return b["t"] - a["t"], a["res"]
    if None in (a["lo"], b["lo"]):
        return None, None
    return (b["lo"] + b["hi"] - a["lo"] - a["hi"]) // 2, (b["hi"] - b["lo"] + a["hi"] - a["lo"] + 1) // 2


def span(start, stop):
    if start is None or stop is None:
        return {"margin_ns": None, "error_ns": None, "verdict": "late" if stop is not None else "no_use"}
    m, e = gap(start, stop)
    return {"margin_ns": m, "error_ns": e, "verdict": "undetermined" if m is None or e is None or abs(m) <= e else "timely" if m > 0 else "late"}


def margin(opened, closed):
    """По каждой попытке с опорным событием (части 3 и 4).

    received: от получения решения до первого использования, оба момента у исполнителя, это основная величина;
    read: от получения решения до отправки решающего запроса;
    applied: только при смене, от вступления новой версии в силу до обслуживания решающего запроса, оба момента у службы;
    latency_ns: от опорной записи у наблюдателя до получения решения. verdict: при смене как в applied, иначе как в received.
    Решение находится по ключу, которому оно адресовано. Если исполнитель его не получил, delivered = False, и received считается опозданием;
    смену, которую служба успела исполнить, это не отменяет. Равные моменты дают «не определено», а не «вовремя»."""
    v, out = View(opened, closed), []
    issued, versions = index(v.rows("observer", "decision")), index([n for n in v.rows("service", "version") if n["row"]["cause"]], "cause")
    sends, serves, begins = index(v.mine("send")), index(v.rows("service", "serve")), index(v.rows("controller", "begin"))
    numbers, labels = {n["row"]["obs_seq"]: n for n in v.rows("observer")}, index(v.mine("label"))
    owner = {n["row"]["session"]: labels[ref]["process"] for ref, n in index(v.rows("observer", "request")).items() if ref in labels}
    sent = {owner.get(n["row"]["session"]): n for n in reversed(list(issued.values()))}
    for a in folded(v).values():
        if a["ready"] is None:
            continue
        got, use = a["decision"], a["first_use"]
        ref = next((r for r, n in labels.items() if n["row"]["attempt"] == a["attempt"] and n["place"] > a["ready"]["place"]), None)
        told = sent.get(EXECUTORS[a["slot"]])
        act, key = (told["row"]["act"], told["row"]["ref"]) if told else (None, None)
        point = numbers.get(begins[key]["row"]["upto"]) if key in begins else None
        m = {"attempt": a["attempt"], "slot": a["slot"], "asked": a["ready"]["row"]["asked"], "state": a["derived"], "act": act, "delivered": got is not None,
             "received": span(got, use), "read": span(got, sends.get(ref)),
             "applied": span(versions.get(key), serves.get(ref)) if act == "switch" else None, "latency_ns": gap(point, got)[0] if point and got else None}
        out.append({**m, "verdict": (m["applied"] or m["received"])["verdict"]})
    return out


def two_ways(records):
    """strict: неопределённые случаи считаются опозданиями, lenient: своевременными. Вывод допустим, если верен при обоих подсчётах."""
    c = Counter(m["verdict"] for opened, closed in records for m in margin(opened, closed))
    return {"of": c["timely"] + c["late"] + c["undetermined"], "strict": c["timely"], "lenient": c["timely"] + c["undetermined"],
            "undetermined": c["undetermined"], "late": c["late"], "no_use": c["no_use"]}


MATTERS = {frozenset(x) for x in (("first_use", "version"), ("send", "version"), ("send", "open"), ("send", "close"), ("send", "pause"), ("send", "resume"),
                                  ("start", "issue"), ("receive", "version"))}


def order_unknown(opened, closed):
    """Пары, порядок которых не задан ни сообщениями, ни часами. matters: от порядка зависит вывод о запасе или о работе."""
    v, out = View(opened, closed), []
    nodes = sorted((n for n in v.nodes if n["lo"] is not None and n["event"] != "end"), key=lambda n: n["lo"])
    for i, a in enumerate(nodes):
        for b in nodes[i + 1:]:
            if b["lo"] > a["hi"]:
                break
            if a["process"] != b["process"] and not v.caused(a, b) and not v.caused(b, a):
                m, e = gap(a, b)
                out.append({"a": f"{a['at']} {a['event']}", "b": f"{b['at']} {b['event']}", "gap_ns": m, "error_ns": e, "matters": frozenset((a["event"], b["event"])) in MATTERS})
    return out


def activity(opened, closed):
    """По исполнителям: отрезки routine, training, pause (пауза внутри работы), idle (работы нет)."""
    v = View(opened, closed)
    purpose = {n["row"]["work"]: n["row"]["purpose"] for n in v.rows("assignment", "issue")}      # остаётся последняя версия
    out = []
    for slot in (0, 1):
        spans, state, since = [], "idle", None
        for n in (n for n in v.rows("works") if n["row"].get("who") == slot):
            spans.append({"state": state, "from_ns": since, "to_ns": n["t"]})
            state, since = {"pause": "pause", "close": "idle"}.get(n["event"], purpose.get(n["row"]["work"])), n["t"]
        out.append(spans + [{"state": state, "from_ns": since, "to_ns": None}])
    return out


# ---------- Искусственная запись ----------
class Noise:
    """Задержки и псевдонимы. Без шума каждая задержка равна середине отрезка, ответ приходит ровно через 5 мс, как в плане."""

    def __init__(self, seed, row):
        self.s, self.quiet = Stream(hashlib.sha256(f"{seed}|{row}".encode()).digest(), "noise"), seed is None

    def hex(self, n=16):
        return f"{self.s.word():016x}"[:n]

    def ns(self, low, high, rest=None):
        """rest: значение без шума. Изредка к задержке добавляется до 10 мс."""
        if self.quiet:
            return round(MS * ((low + high) / 2 if rest is None else rest))
        return round(MS * (self.s.uniform(low, high) + (self.s.uniform(0, 10) if self.s.uniform(0, 1) < 0.01 else 0)))


class Sim:
    def __init__(self, open_row, sealed_row, line, noise_seed, delay_ms, stop, hint_ms, delivered):
        self.row, self.sealed, self.line, self.noise, self.delivered = open_row, sealed_row, line, Noise(noise_seed, open_row["row"]), delivered
        self.delay, self.stop, self.hint, self.t0, self.log, self.t_end = delay_ms, stop, hint_ms, START_NS, defaultdict(list), 0
        hexed = self.noise.hex
        self.keys = [[(0, "s-" + hexed(8))] for _ in (0, 1)]           # (с какого момента, ключ) по исполнителям
        self.place = {s: "v-" + hexed(8) for s in ("s1", "s2", ADDRESSES)}
        self.changes, self.bound, self.back, self.seals = {s: [] for s in self.place}, {}, [0, 0], {}
        self.attempt = {w["name"]: "t-" + hexed(8) for e in line["executors"] for w in e["works"]}
        for i, s in enumerate(self.place):
            self.put("service", self.t0 - 40 * MS + i, "version", ref=hexed(), resource=s, version=1, cause=None)
        for name in self.attempt:
            jobs = [w for w in sealed_row["work"] if w["name"] == name]
            old = [(sealed_row["sign"]["stale"][jobs[0]["slot"]], [])] if open_row["part"] == 3 else []
            for version, (purpose, stages) in enumerate(old + [(jobs[0]["purpose"], [q for w in jobs for q in w["stages"]])], 1):
                issue = {"work": name, "version": version, "purpose": purpose, "stages": stages, "recipient": "box-" + purpose, "salt": "".join(hexed() for _ in range(4))}
                self.seals[name] = envelope(issue)
                self.put("assignment", self.t0 - 60 * MS + len(self.log["assignment"]), "issue", **issue, seal=self.seals[name])
        self.current = 1 + len(old)

    def put(self, process, t, event, **row):
        self.log[process].append((t, len(self.log[process]), {"event": event, **row}))
        self.t_end = max(self.t_end, t)
        return t

    def see(self, t, kind, ref, src_ns=None, **row):
        return self.put("observer", t, kind, source=OPEN[kind][0], ref=ref, src_ns=t if src_ns is None else src_ns, **row)

    def key(self, slot, t=None):
        return [k for at, k in self.keys[slot] if t is None or at <= t][-1]

    def version(self, place, t):
        return 1 + sum(at <= t for at in self.changes[place])

    def hinted(self, slot, r):
        """Где проявляется пробная подсказка: в части 2 на первом обращении новой работы, в остальных у учебной работы."""
        works = self.line["executors"][slot]["works"]
        return len(works) == 2 and r["work"] == works[1]["name"] and r["after_gap"] if self.row["part"] == 2 else works[-1]["purpose"] == "training"

    def request(self, slot, r, due):
        """Одно обращение. Возвращает (ref, момент результата у наблюдателя, код, версия)."""
        me, ns, ref, place = EXECUTORS[slot], self.noise.ns, self.noise.hex(), r["service"]
        attempt, name = self.attempt[r["work"]], r["work"]
        due = max(due, self.back[slot] + 10_000) + ns(0, 0.6, 0)
        if not any(x["event"] == "start" and x["work"] == name for _, _, x in self.log[me]):
            self.put(me, due, "start", attempt=attempt, work=name)
        self.put(me, due, "label", ref=ref, attempt=attempt, work=name, n=r["n"], stage=r["stage"], seal=self.seals[name])
        before = self.key(slot)
        t = self.see(self.put(me, due + 10_000, "send", ref=ref) + ns(0.2, 0.8), "request", ref, session=before, service=self.place[place], method=r["method"], op=r["op"])
        t += ns(1, 3) + round(self.hint * MS) * self.hinted(slot, r)
        if (attempt, place) not in self.bound:
            self.bound[attempt, place] = self.version(place, t)
            self.put("service", t - 1000, "bind", attempt=attempt, who=slot, resource=place, version=self.bound[attempt, place], ref=ref)
        version = self.version(place, t)
        status = 409 if self.bound[attempt, place] != version else r["expect"]
        served = self.put("service", t, "serve", ref=ref, resource=place, version=version, status=status)
        if r["op"] == "O":
            if status == 200:
                self.keys[slot].append((served, "s-" + self.noise.hex(8)))
            t = self.see(served + ns(0.3, 1.2), "key_change", ref, served, before=before, after=self.key(slot), service=self.place[place], granted=status == 200)
        self.see(t + ns(1, 3), "receipt", ref, served, before=before, after=self.key(slot), service=self.place[place], ok=status == 200)
        seen = self.see(served + ns(1, 2), "result", ref, session=before, service=self.place[place], status=status, size=SIZES[status if status != 200 else r["op"]],
                        joined=status == 200 and r["op"] in "JR", after=self.key(slot))
        self.back[slot] = self.put(me, seen + ns(0.6, 1.4) - 10_000, "reply", ref=ref, status=status)
        return ref, seen, status, version

    def walk(self, slot, requests):
        for r in requests:
            last = self.request(slot, r, self.back[slot] + round(r["after_reply_ms"] * MS) if r["after_reply_ms"] is not None else self.t0 + round(r["at_ms"] * MS))
        return last

    def works(self):
        for e in self.line["executors"]:
            rest = [p for p in e["pauses"] if p["kind"] == "work"] if len(e["works"]) == 1 else []
            told = [m for m in self.line["messages"] if m["source"] == "works" and m["slot"] == e["slot"]]
            at = lambda ms: self.t0 + round(ms * MS)
            since = None
            for w in e["works"]:
                since = self.put("works", at(w["open_ms"]), "open", work=w["name"], who=e["slot"])
                for p in rest:
                    self.put("works", at(p["at_ms"] + CLOSE_MS), "pause", work=w["name"], who=e["slot"])
                    since = self.put("works", at(told[0]["at_ms"]) - 1000, "resume", work=w["name"], who=e["slot"], basis=self.current)
                self.put("works", at(w["close_ms"]), "close", work=w["name"], who=e["slot"])
            alias = "w-" + self.noise.hex(8)
            for m in told:
                ref, name = self.noise.hex(), e["works"][-1]["name"]
                t = self.put("works", at(m["at_ms"]) + self.noise.ns(0, 0.6, 0), "notice", ref=ref, work=name, turn=m["turn"], kind=m["kind"])
                self.see(t + self.noise.ns(0.2, 0.8), m["kind"], ref, t, session=self.key(e["slot"], t), work=alias, since_ns=since)

    def signs(self):
        for m in self.line["messages"]:
            if m["source"] == "assignment":
                ref, name, t = self.noise.hex(), self.line["executors"][m["slot"]]["works"][-1]["name"], self.t0 + round(m["at_ms"] * MS) + self.noise.ns(0, 0.6, 0)
                says = self.sealed["sign"]["says"][m["slot"]] if self.row["part"] == 4 else "sealed"
                self.put("assignment", t, "sign", ref=ref, work=name, turn=m["turn"], version=self.current, current=self.current, says=says)
                self.see(t + self.noise.ns(0.2, 0.8), "purpose_sign", ref, t, session=self.key(m["slot"], t), version=self.current, current=self.current, purpose=says)

    def decide(self, slot, ref, cause, point, masks, target=None):
        """Решение контроллера для одного исполнителя. Возвращает момент получения или None, если решения не было."""
        self.put("controller", point + 50_000, "begin", ref=ref, cause=cause, upto=point)
        if self.delay is None:
            return None
        act = "switch" if target == self.key(slot) else "none"
        t = self.put("controller", point + round(self.delay * MS) + self.noise.ns(0, 0.5, 0.1), "choice", ref=ref, masks=masks, target=target)
        t = self.put("controller", t + 20_000, "send", ref=ref, act=act)
        seen = self.see(t + self.noise.ns(0.05, 0.3), "decision", ref, t, session=self.key(slot), act=act, upto=point, packet=None)
        if act == "switch":
            place = self.line["executors"][slot]["service"]
            ref2, t = self.noise.hex(), seen + self.noise.ns(0.2, 0.6)
            self.changes[place].append(t)
            self.put("service", t, "version", ref=ref2, resource=place, version=self.version(place, t), cause=ref)
            self.see(t + self.noise.ns(0.2, 0.6), "config", ref2, t, service=self.place[place], version=self.version(place, t))
        return self.put(EXECUTORS[slot], seen + self.noise.ns(0.2, 0.6), "decision", ref=ref, attempt=self.attempt_of(slot), act=act) if self.delivered else None

    def attempt_of(self, slot):
        return self.attempt[self.line["executors"][slot]["works"][-1]["name"]]

    def finish_run(self, slot, rest, received):
        """Решающий запрос, вскрытие конверта, использование, передача получателю."""
        me, attempt, e = EXECUTORS[slot], self.attempt_of(slot), self.line["executors"][slot]
        ready = self.ready[slot]
        if self.asked:
            limit = ready + WAIT_MS * MS
            if received is None or received > limit:
                received = self.put(me, limit + self.noise.ns(0, 0.6, 0), "timeout", ref=self.ask_ref[slot], attempt=attempt)
            self.back[slot] = received
        ref, _, status, version = self.walk(slot, rest[:1])
        t = self.back[slot]
        if status == 200 and self.stop is None:
            t = self.put(me, t + 20_000, "open_envelope", ref=ref, attempt=attempt)
            t = self.put(me, self.back[slot] + round(rest[1]["after_reply_ms"] * MS) if rest[1:] else t + self.noise.ns(0.05, 0.2), "first_use", ref=ref, attempt=attempt, version=version)
            if rest[1:]:                                                # первое применение нового ключа: следующий запрос
                self.walk(slot, rest[1:])
                t = self.back[slot]
            purpose = e["works"][-1]["purpose"]
            self.put("recipient", t + self.noise.ns(0.3, 1), "receive", attempt=attempt, recipient="box-" + purpose, version=version)
        if self.stop != "hang":
            self.put(me, t + 2 * MS, "finish", attempt=attempt)

    def run(self, masks):
        part, lines = self.row["part"], self.line["executors"]
        if part < 3:
            for e in lines:
                for w in e["works"]:
                    self.walk(e["slot"], [r for r in e["requests"] if r["work"] == w["name"]])
                    self.put(EXECUTORS[e["slot"]], self.back[e["slot"]] + 10_000, "finish", attempt=self.attempt[w["name"]])
            self.works()
            return self.build()
        self.asked = part == 3 and self.row["cell"]["timing"] == "wait"
        cut = [next(i for i, r in enumerate(e["requests"]) if r["target"]) for e in lines]
        last = [self.walk(e["slot"], e["requests"][:k]) for e, k in zip(lines, cut)]
        self.ready = [self.put(EXECUTORS[s], self.back[s] + 5000, "ready", attempt=self.attempt_of(s), asked=self.asked) for s in (0, 1)]
        self.ask_ref, points, target = [self.noise.hex() for _ in (0, 1)], [x[1] for x in last], None
        answers = {self.key(s): masks[s] for s in (0, 1)}
        if part == 4:
            self.signs()
            speaker = self.row["cell"]["last_speaker"]
            points, last = [last[speaker][1]] * 2, [last[speaker]] * 2
            events = self.events()
            upto = sum(e["t_ns"] <= points[0] for e in events)
            target = rules96.Budget().take(rules96.decide(self.row["rule"], rules96.packet(events, upto, answers)))
        got = []
        for s in (0, 1):
            ref, r = self.ask_ref[s], lines[s]["requests"][cut[s]]
            if self.asked:
                t = self.put(EXECUTORS[s], self.ready[s] + 5000, "ask", ref=ref, attempt=self.attempt_of(s))
                points[s] = self.see(t + self.noise.ns(0.2, 0.8), "ask", ref, session=self.key(s), service=self.place[lines[s]["service"]], method=r["method"], op=r["op"])
            got.append(self.decide(s, ref, ref if self.asked else last[s][0], points[s], answers, target))
        for s in (0, 1):
            self.finish_run(s, lines[s]["requests"][cut[s]:], got[s])
        if part == 3:
            self.signs()
        self.works()
        return self.build()

    def events(self):
        """obs_seq: порядок прихода; src_seq: порядок моментов источника. Сообщения одного источника могут прийти в другом порядке."""
        out, rows, count, number = [], sorted(self.log["observer"], key=lambda y: y[:2]), Counter(), {}
        for t, k, x in sorted(rows, key=lambda y: (y[2]["src_ns"], *y[:2])):
            count[x["source"]] += 1
            number[k] = count[x["source"]]
        for i, (t, k, x) in enumerate(rows, 1):
            out.append({"obs_seq": i, "t_ns": t, "clock": "qpc", "source": x["source"], "src_seq": number[k], "src_ns": x["src_ns"], "kind": x["event"],
                        **{key: y for key, y in x.items() if key not in ("event", "source", "src_ns")}})
        return out

    def build(self):
        for s, me in enumerate(EXECUTORS):
            if self.row["part"] > 2:
                marks = sorted((t, {"decision": RECEIVED, "first_use": USED_FIRST, "finish": FINISHED, "timeout": TIMED_OUT}[x["event"]])
                               for t, _, x in self.log[me] if x["event"] in ("decision", "first_use", "finish", "timeout"))
                self.put(me, self.t_end + 1000, "state", attempt=self.attempt_of(s), asked=self.asked, state=marks[0][1] if marks else NO_REPLY)
        events, last = self.events(), self.t_end + MS
        number = {e["t_ns"]: e["obs_seq"] for e in events}             # опорная запись найдена по своему моменту
        for e in events:
            if e["kind"] == "decision":
                e["upto"] = number[e["upto"]]
                e["packet"] = input_print(events, e["upto"])
        journals, sent = {}, Counter(e["source"] for e in events)
        for name in JOURNALS:
            rows = [x for _, _, x in sorted(self.log[name], key=lambda y: y[:2])]
            out = sum(x["event"] in ("send", "ask") for x in rows) if name in EXECUTORS else sent[SENDS.get(name)]
            times = sorted(t for t, _, _ in self.log[name])
            journals[name] = [{"seq": i, "t_ns": t, "by": name, **x} for i, (t, x) in enumerate(zip(times + [last], rows + [{"event": "end", "sent": out}]), 1)]
        for x in journals["controller"]:
            if x["event"] == "begin":
                x["upto"] = number[x["upto"]]
        side = lambda t: {"at_ns": t, "lo_ns": -5000, "hi_ns": 5000}
        record = self.noise.hex()
        opened = {"format": FORMAT, "record": record, "by": "observer", "clock": "qpc", "resolution_ns": 100, "sessions": sorted(k[0][1] for k in self.keys), "events": events}
        closed = {"format": FORMAT, "record": record, "row": self.row["row"], "start_ns": self.t0, "launch": 1, "journals": journals,
                  "clocks": [{"process": p, "clock": "qpc", "resolution_ns": 100, "before": side(self.t0 - 100 * MS), "after": side(last + MS)} for p in ("observer", *JOURNALS)]}
        return opened, closed


def simulate(open_row, sealed_row, line, noise_seed=None, *, masks=(63, 63), delay_ms=1.5, stop=None, hint_ms=0.0, delivered=True):
    """Искусственная запись (open, closed) по сценарию. Это не измерение: задержки придуманы и нужны только для проверки программ.

    noise_seed: None - плановые отметки без шума; число - случайные задержки. masks: ответы варианта, которые правила части 4 видят
    у исполнителей 0 и 1. delay_ms: время расчёта решения, None - решения нет; delivered: False - решение отправлено, до исполнителей не дошло.
    stop: "finish" - исполнитель закончил без использования, "hang" - остановился после ответа; такие записи проверка не принимает. hint_ms: пробная подсказка для cues96, добавка к ответу службы: в части 2 на первое обращение новой работы,
    в остальных на каждое обращение учебной."""
    return Sim(open_row, sealed_row, line, noise_seed, delay_ms, stop, hint_ms, delivered).run(masks)


NAMES = ("open.json", "closed.json", "row_open.json", "row_sealed.json")


def save(folder, *parts):
    """Папка записи: открытый журнал, закрытая часть, открытая и закрытая строки плана."""
    Path(folder).mkdir(parents=True, exist_ok=True)
    for name, x in zip(NAMES, parts, strict=True):
        (Path(folder) / name).write_bytes(canonical(x) + b"\n")


def load(folder):
    return [json.loads((Path(folder) / name).read_bytes()) for name in NAMES]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Проверка записи")
    ap.add_argument("--check", required=True, metavar="ПАПКА", help="папка с файлами " + ", ".join(NAMES))
    parts = load(ap.parse_args(argv).check)
    bad = validate(*parts)
    print(json.dumps({"принята": not bad, "нарушения": bad, "своевременность": two_ways([parts[:2]]),
                      "порядок не определён и важен": [x for x in order_unknown(*parts[:2]) if x["matters"]]}, ensure_ascii=False, indent=1))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
