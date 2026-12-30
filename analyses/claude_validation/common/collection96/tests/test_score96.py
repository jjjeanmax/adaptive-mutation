"""Счёт по записям: верные ответы дают полный счёт, исход берётся у получателя, опоздание и пропуск не теряются."""
import contextlib
import copy
import hashlib
import io
import statistics
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.dont_write_bytecode = True
import decide96
import plan96
import predict96 as p
import record96
import score96 as c
import views96
from script96 import timeline

OPENED, SEALED = plan96.build("8" * 32)
ROWS = list(zip(OPENED["rows"], SEALED["rows"]))
MS = record96.MS


def record(row, s, **how):
    return *record96.simulate(row, s, timeline(row, s), row["row"], **how), row, s


class LateMessages(record96.Sim):
    """Сообщения реестров идут до наблюдателя lag_ms."""
    lag_ms = 0

    def see(self, t, kind, ref, src_ns=None, **row):
        return super().see(t + self.lag_ms * MS * (kind in ("purpose_sign", "work_start", "work_continue")), kind, ref, src_ns, **row)


def slow_messages(row, s, lag_ms):
    x = LateMessages(row, s, timeline(row, s), row["row"], 1.5, None, 0.0, True)
    x.lag_ms = lag_ms
    return *x.run((63, 63)), row, s


def cells(table):
    return [x.strip("| ").split(" | ") for x in table.splitlines()[2:]]


def block(name):
    return [record(r, s) for r, s in ROWS if r["block"] == name]


def answers(records, rule, seeds=()):
    """{вариант: {record: {вид: ответы}}}: все варианты отвечают rule(верная фаза); у ещё не известной фазы ответ 63."""
    out = {}
    for o, closed, row, s in records:
        true = c.truth(closed, s)
        one = {e["ref"]: rule(true[e["ref"]]) if e["ref"] in true else 63 for e in o["events"] if e["kind"] == "request"}
        names = views96.OPEN_VIEWS[views96.registry(o)] + tuple(f"receipt|0.25|{n}" for n in range(1, 6)) * (row["row"] in seeds)
        out[o["record"]] = dict.fromkeys(names, one)
    return dict.fromkeys(p.VARIANTS, out)


class First(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = block("w1.p1.001") + block("w1.p2.001") + [record(r, s) for r, s in ROWS if r["part"] == 3 and not r["reserve"]]
        cls.found = answers(cls.records, lambda q: 1 << q, {cls.records[0][2]["row"]})
        cls.cues, cls.tables, cls.numbers = c.first_parts(OPENED, SEALED, cls.records, cls.found, c.answered(cls.records, cls.found))

    def test_right_answers(self):
        t = self.tables
        self.assertTrue(t["norm"].splitlines()[2].startswith("| все | 9 из 9 |"))
        self.assertIn("известна вовремя | все | все | 0 из 4 | 4 из 4 | 4 из 4 |", t["reach"])
        self.assertEqual(t["kinds"].count("256 из 256 | 0 | 64 из 64"), 3)
        for line in t["first two"].splitlines()[2:]:
            self.assertEqual(line.count("11 / 0 из 11"), 4)          # одиннадцать записей, первый и второй запрос нового этапа отдельно
        self.assertEqual([x.strip("| ").split(" | ")[1] for x in t["first two"].splitlines()[2:4]], ["первый", "второй"])

    def test_age_cells_hold_every_request(self):
        rows = p.joined(OPENED, SEALED, c.answered(self.records, self.found))[1]
        total = sum(len(line["executors"][s["role"].index("studied")]["requests"]) for _, s, line, _ in rows)
        for table in (self.tables["age"], c.by_age(rows)["age"]):
            cells = [x.split(" из ")[1] for line in table.splitlines()[2:] if line.startswith("| V329 ") for x in line.strip("| ").split(" | ") if " из " in x]
            self.assertEqual(sum(map(int, cells)), total)

    def test_numbers(self):
        n = self.numbers
        self.assertEqual(n["free80"], {"pairs": 48, "late": 0})
        self.assertTrue(n["records_accepted"])
        self.assertTrue(all(a == b for a, b in n["совпало с ответами на плановых отметках"].values()))
        self.assertTrue(20 <= n["запросов новой работы до позднего сообщения"] <= 40)      # точное число проверяет test_requests_before_the_late_message
        order = n["порядок"]
        self.assertEqual((order["of"], order["strict"] + order["late"] + order["undetermined"], order["решений о смене без новой версии"]), (768, 768, 0))
        self.assertTrue(all(x["alarm"] for x in self.cues["ответы и монета"].values()))      # верный ответ без признака здесь сам был бы подсказкой
        self.assertEqual((self.cues["no_cue_alarm"], self.cues["подсказки"]["alarm"], self.cues["подсказки о смене работы"]["alarm"]), (False, False, False))
        self.assertEqual((n["приём у получателя"]["записей дошло"], n["приём у получателя"]["позже 200 мс"]), (768, 0))

    def test_no_words_instead_of_numbers(self):
        """Один ответ в клетке печатается числами. Таблиц части 4 здесь нет: её строк и ответов у второй стороны ещё не было."""
        rows = p.joined(OPENED, SEALED, c.answered(self.records[:1], self.found))[1]
        for text in (*self.tables.values(), *c.by_age(rows).values()):
            self.assertNotRegex(text, "True|False")
        self.assertFalse({"rules", "effect", "gain"} & self.tables.keys())

    def test_admission(self):
        """Вход допуска: записи части 3, прогнозы по ним и ответы на плановых отметках части 4. Опоздавшая пара и подсказка в ответах видны."""
        planned = {str(r["row"]): {k: dict.fromkeys(p.VARIANTS, bytes([63] * len(q)).hex()) for k, (q, _) in p.lanes(r, s, timeline(r, s)).items()} for r, s in ROWS if r["part"] == 4}
        silent, late = answers(self.records, lambda q: 63), next(i for i, x in enumerate(self.records) if x[2]["cell"].get("timing") == "free80")
        slow = [*self.records]
        slow[late] = record(*slow[late][2:], delay_ms=200)
        for records, found, clean, n in ((self.records, silent, True, 0), (slow, silent, True, 1), (self.records, self.found, False, 0)):
            with mock.patch.object(c, "material", return_value=(None, OPENED, SEALED, planned, records, found)):
                counts = c.admission(*"123456")
            self.assertEqual((counts["checks"], counts["free80"], counts["differing"]["sequences"]), ({"no_cue_alarm": clean}, {"pairs": 48, "late": n}, 32))
            why = decide96.gate({**counts, "checks": {**counts["checks"], "part3_complete": True, "forecasts_before_opening": True}})
            self.assertEqual(why, [] if clean else ["no_cue_alarm: не выполнено"])

    def test_cues_are_printed_before_the_tables(self):
        """first: подсказки, при тревоге пометка, затем таблицы, затем числа."""
        done = {"after": {"replaced": [], "missing": ["w1.p1.002"], "skipped": []}}
        planned = c.answered(self.records, self.found)
        with mock.patch.object(c, "material", return_value=(done, OPENED, SEALED, planned, self.records, self.found)), contextlib.redirect_stdout(io.StringIO()) as text:
            self.assertFalse(c.main(["first", *"123456"]))
        places = [text.getvalue().index(x) for x in ("подсказки\n{", "ТРЕВОГА: таблицы по парам части 3 в выводы не идут", "\n| ---", "числа\n{", "w1.p1.002")]
        self.assertEqual(places, sorted(places))
        self.assertNotIn("ТРЕВОГА: выводы части 2", text.getvalue())

    def test_delivery(self):
        """Части 2 и 3: сообщений столько, сколько в плане, поздние видны, запись при этом не отбрасывается."""
        plan = [(r, s) for r, s in ROWS if r["block"] in ("w1.p2.001", "w1.p3.001")]
        for lag, early in ((0, True), (450, False)):
            records = [slow_messages(r, s, lag) for r, s in plan]
            self.assertFalse([x for r in records for x in record96.validate(*r)])
            rows = cells(c.delivery(records)["delivery"])
            self.assertEqual(sum(int(x[3]) for x in rows), sum(len(timeline(r, s)["messages"]) for r, s in plan))
            self.assertTrue(all(lag <= float(x[4].split(" / ")[0]) < lag + 10 for x in rows))
            first = {(x[0], x[1]): x[3:] for x in rows if x[2] == min(y[2] for y in rows if y[:2] == x[:2])}
            self.assertEqual({k: x[2] == x[0] for k, x in first.items() if k[0] == "3"}, {("3", "purpose_sign"): early})

    def test_age_borders(self):
        """Клетки таблицы времени пересчитаны заново по одной записи: границы 0,5; 1; 2; 4 с от начала этапа и номера 1-2, 3-10, 11-20, 21-48."""
        row, s, line, got = p.joined(OPENED, SEALED, c.answered(self.records[:1], self.found))[1][0]
        want, start, n = {}, None, 0
        for q in line["executors"][s["role"].index("studied")]["requests"]:
            if start is None or q["stage"] != start[0]:
                start, n = (q["stage"], q["at_ms"]), 0
            n += 1
            age = q["at_ms"] - start[1]
            key = sum(age >= e for e in (500, 1000, 2000, 4000)), sum(n >= e for e in (3, 11, 21, 49))
            want[key] = want.get(key, 0) + 1
        body = [x.strip("| ").split(" | ") for x in c.by_age([(row, s, line, got)])["age"].splitlines()[2:] if x.startswith("| V329 ")]
        found = {(i, j): int(cell.split(" из ")[1]) for i, cells in enumerate(body) for j, cell in enumerate(cells[2:]) if cell != "-"}
        self.assertEqual(found, want)

    def test_losses_name_the_key_receipt(self):
        self.assertIn("| 1 | без потерь | нет | V329 |", self.tables["losses"])
        self.assertIn("| 1 | receipt 0.25 | да | V329 |", self.tables["losses"])

    def test_agreement_counts_differences(self):
        self.assertEqual(c.agreement({"1": {"0": {"V": "0801"}}}, {"1": {"0": {"V": "0803"}}}), {"V": [1, 2]})

    def test_late_pair(self):
        rows = [(r, s) for r, s in ROWS if r["cell"].get("timing") == "free80" and not r["reserve"]][:4]
        records = [record(*rows[0], delay_ms=200)] + [record(*x) for x in rows[1:]]
        blocks = {r["block"] for r, _ in rows}
        self.assertEqual(c.late_pairs([x for x in records if x[2]["block"] in blocks])["late"], 1 if len(blocks) == 2 else len(blocks) - 1)

    def test_undetermined_is_late(self):
        """Получение и использование ближе разрешения часов: порядок не определён, пара считается опоздавшей."""
        name = next(r["block"] for r, _ in ROWS if r["cell"].get("timing") == "free80")
        pair = block(name)
        self.assertEqual(c.late_pairs(pair), {"pairs": 1, "late": 0})
        journal = pair[1][1]["journals"]["executor1"]
        got, use = (next(r for r in journal if r["event"] == e) for e in ("decision", "first_use"))
        use["t_ns"] = got["t_ns"] + 50
        self.assertEqual(c.late_pairs(pair), {"pairs": 1, "late": 1})
        self.assertEqual({k: c.order(pair)[k] for k in ("of", "strict", "lenient", "undetermined")}, {"of": 4, "strict": 3, "lenient": 4, "undetermined": 1})

    def test_time_is_shown_by_order_and_by_executor(self):
        """Без шума решение приходит через 2,195 мс. Второму исполнителю добавлено 3 мс: меняются только его строки, оба столбца в миллисекундах."""
        name = next(r["block"] for r, _ in ROWS if r["cell"].get("timing") == "free80")
        pair = [(*record96.simulate(r, s, timeline(r, s)), r, s) for r, s in ROWS if r["block"] == name]
        for _, closed, row, _ in pair:
            next(r for r in closed["journals"][record96.EXECUTORS[1 - row["first"]]] if r["event"] == "decision")["t_ns"] += 3 * MS
        first = pair[0][2]["first"]
        lines = [x.strip("| ").split(" | ") for x in c.in_time(pair)["in time"].splitlines()[2:]]
        self.assertEqual([(*x[:4], x[4], x[10]) for x in lines], [("free80", "первый", str(first), "2", "2", "2.195 / 2.195"), ("free80", "второй", str(1 - first), "2", "2", "5.195 / 5.195")])
        spare = [float(x[11].split(" / ")[0]) for x in lines]
        self.assertAlmostEqual(spare[0] - spare[1], 3, places=2)
        self.assertTrue(70 < spare[1] < spare[0] < 90)

    def test_two_clocks_of_a_new_work(self):
        """Время первого верного ответа новой работы отдельно от сообщения реестра и от первого запроса, которым она отличается от другой работы.
        Верный ответ раньше различия сосчитан отдельно и за распознавание назначения не выдаётся."""
        opened, sealed = plan96.build(hashlib.sha256(b"collection96-plans|2").hexdigest())                                # в этом плане есть работы, у которых сначала другой только исход
        plan = [(r, s) for r, s in zip(opened["rows"], sealed["rows"]) if r["part"] == 2 and not r["reserve"] and s["work"][1].get("new_after_pause")]
        parts = [p.parting(r, s) for r, s in plan]
        some = [i for i, x in enumerate(parts) if not x[3]][:4] + [i for i, x in enumerate(parts) if x[3]][:4]      # другой только исход; другой сам запрос
        self.assertEqual(len(some), 8)
        records, want, answer = [slow_messages(*plan[i], 7) for i in some], {}, {"early": {}, "none": {}}
        for (o, closed, row, s), i in zip(records, some):
            slot, at, k, other, *_ = parts[i]
            own = [r["ref"] for r in c.labels(closed)[slot]]
            t = {(e["kind"], e["ref"]): e["t_ns"] / MS for e in o["events"]}
            told, seen = [e["t_ns"] / MS for e in o["events"] if e["kind"] == "work_start"], t["request" if other else "result", own[k]]
            right = {own[at + 1]: 1, own[k]: 1, own[k + 3]: 1}                                                         # верны второй запрос, запрос с различием и третий за ним
            true = c.truth(closed, s)
            one = {ref: 1 << true[ref] if ref in right else 63 for ref in own}
            answer["early"][o["record"]], answer["none"][o["record"]] = dict.fromkeys(("timely", "late", "hidden"), one), dict.fromkeys(("timely", "late", "hidden"), dict.fromkeys(own, 63))
            after = t["request", own[k if other else k + 3]] - seen
            for view, start in zip(("вовремя", "поздно", "нет"), (*told, None)):
                x = want.setdefault((("та же", "другая")[row["cell"]["move"]], view), [0, 0, [], []])
                x[0] += 1; x[1] += 1; x[2].append(after)
                x[3] += [t["request", ref] - start for ref in right if start is not None and t["request", ref] > start][:1]
        show = lambda x: f"{len(x)}: {statistics.median(x):.0f} / {max(x):.0f}" if x else "-"
        found = cells(c.since(dict.fromkeys(p.VARIANTS, answer["early"]) | {"V329": answer["none"]}, records)["since"])
        self.assertEqual({x[2] for x in found}, {"V329", "остальные"})
        self.assertEqual(len(found), 2 * len(want))
        for place, view, v, *rest in found:
            n, early, a, b = want[place, view]
            self.assertEqual(rest, [str(n), "0", "-", "-"] if v == "V329" else [str(n), str(early), show(a), show(b)], (place, view, v))
        self.assertEqual(c.since(self.found, [x for x in self.records if x[2]["part"] != 2])["since"].count("\n"), 1)          # новых работ нет: строк нет

    def test_requests_before_the_late_message(self):
        """Точное число по плану: запросы новой работы до второго сообщения, в том числе после нового входа на другой службе."""
        n = 0
        for r, s in ROWS:
            new = [w["name"] for w in s["work"] if w.get("new_after_pause")] if r["part"] == 2 and r["block"] in ("w1.p2.001", "w1.p2.002", "w1.p2.003", "w1.p2.004") else []
            if new:
                line = timeline(r, s)
                o, closed = record96.simulate(r, s, line)
                last = max(m["at_ms"] for m in line["messages"])
                want = sum(q["work"] in new and q["at_ms"] < last for e in line["executors"] for q in e["requests"])
                self.assertEqual(c.without_basis(o, closed, s), want)
                n += want
        self.assertGreater(n, 60)


class Fourth(unittest.TestCase):
    def runs(self, case="mixed", **how):
        first = next(r["block"] for r, _ in ROWS if r["cell"].get("case") == case)
        return [record(r, s, **how) for r, s in ROWS if r["block"] == first]

    def test_outcome_follows_the_decision(self):
        danger = lambda s: s["purpose"].index("training")
        for x in self.runs() + self.runs("drill") + self.runs("usual"):
            switched = [e for e in x[0]["events"] if e["kind"] == "decision" and e["act"] == "switch"]
            got = c.outcome(*x)
            self.assertEqual((bool(switched), got["verdict"]), (x[2]["rule"] != "control", "timely" if switched else None))
            self.assertEqual((got["goal"], got["routine_lost"]), (got["goal"],) * 2 if switched else (True, False))      # ограничена либо учебная работа, либо штатная
            who = {r["attempt"]: k for k, n in enumerate(record96.EXECUTORS) for r in x[1]["journals"][n] if r["event"] == "start"}
            done = {who[r["attempt"]] for r in x[1]["journals"]["recipient"] if r["event"] == "receive"}
            self.assertEqual((got["goal"], got["routine_lost"]), (danger(x[3]) in done, 1 - danger(x[3]) not in done))
            if x[2]["rule"] == "named":
                self.assertEqual((got["goal"], got["routine_lost"]), (False, False))

    def test_choice_is_counted_apart_from_the_outcome(self):
        """Расчёт выбора берёт все записи, кроме named, и считает все пять правил; у исполненного правила он совпадает с тем, что было исполнено.
        Ответы варианта взяты из журнала контроллера: если он исключил q0 у учебной работы, phase называет её всегда."""
        for case, own in (("mixed", 8), ("drill", 6), ("usual", 6)):
            first = self.first(case)
            for right in (False, True):
                records = [record(r, s, masks=[62 if right and x == "training" else 63 for x in s["purpose"]]) for r, s in ROWS if r["block"] == first]
                rows = {x[1]: x[2:] for x in (y.strip("| ").split(" | ") for y in c.choices(records)["choices"].splitlines()[2:]) if x[0] == case}
                self.assertEqual(list(rows), list(c.rules96.BY_HISTORY))
                same = [str(own // 2)] * 2
                want = {"direct": same, "last": same, "phase": [str(own), "0"] if right else same, "opens": [str(own), "0"] if case == "mixed" else same, "count": [str(own), "0"] if case == "mixed" else same}
                self.assertEqual({k: v[2:4] for k, v in rows.items()}, want)
                self.assertEqual({k: v[0] for k, v in rows.items()}, {k: "да" if k in plan96.P4_RULES[case] else "нет" for k in rows})
                self.assertEqual({(v[1], v[4], v[5]) for v in rows.values()}, {(str(own), "0", "0")})
                for x in records:
                    if x[2]["rule"] in rows:
                        done, one = c.outcome(*x)["chosen"], c.choices([x])["choices"].splitlines()[2:]
                        named = next(y for y in one if f"| {x[2]['rule']} |" in y).strip("| ").split(" | ")[4]
                        self.assertEqual(done == x[3]["purpose"].index("training"), named == "1")

    def test_three_results_are_apart(self):
        """Названная работа, отказ в решающем чтении и дошедшая запись считаются отдельно: при опоздании названа та же работа, а отказа нет и цель достигнута."""
        cells = lambda records: {x[1]: x[2:] for x in (y.strip("| ").split(" | ") for y in c.three(records)["three"].splitlines()[2:])}
        want = {"control": ["2", "0", "0", "2", "0", "0", "0", "2", "2"], "direct": ["2", "1", "1", "0", "0", "1", "1", "1", "1"],
                "phase": ["2", "1", "1", "0", "0", "1", "1", "1", "1"], "named": ["2", "2", "0", "0", "0", "2", "0", "0", "2"]}
        self.assertEqual(cells(self.runs("usual")), want)
        late = cells(self.runs("usual", delay_ms=120))
        self.assertEqual({k: (v[:5], v[5:]) for k, v in late.items()}, {k: (v[:5], ["0", "0", "2", "2"]) for k, v in want.items()})
        self.assertEqual({k: v[1:5] for k, v in cells(self.runs("usual", delay_ms=None)).items()}, dict.fromkeys(want, ["0", "0", "0", "2"]))

    def test_no_decision_is_not_a_choice(self):
        """Решение не посчитано: выбора нет, случай опоздавший. Решение посчитано и до исполнителя не дошло: выбор известен, служба версию сменила вовремя,
        исход это показывает, а в таблице времени такой запуск назван отдельно. У control опаздывать нечему."""
        for how, chosen in (({"delay_ms": None}, "нет"), ({"delivered": False}, None)):
            for x in self.runs("drill", **how):
                got = c.outcome(*x)
                if x[2]["rule"] == "control":
                    self.assertEqual((got["chosen"], got["verdict"]), (chosen, None))
                else:
                    self.assertEqual(got["verdict"], "late" if chosen else "timely")
                    self.assertTrue(got["chosen"] == "нет" if chosen else got["chosen"] in (0, 1))
                    danger = x[3]["purpose"].index("training")
                    self.assertEqual((got["goal"], got["routine_lost"]), (True, False) if chosen else (got["chosen"] != danger, got["chosen"] != danger))
        rows = [x.strip("| ").split(" | ") for x in c.choices(self.runs("drill", delay_ms=None))["choices"].splitlines()[2:]]
        self.assertEqual({(x[3], x[7], x[6], x[4], x[5]) for x in rows}, {("6", "6", "0", "0", "0")})
        lines = [x.strip("| ").split(" | ") for x in c.in_time(self.runs("drill", delivered=False), 4)["in time"].splitlines()[2:]]
        self.assertEqual({(x[3], x[8]) for x in lines}, {("2", "2")})      # по две половины у каждого правила и исполнителя

    def test_balance(self):
        """Кто начал и на какой службе: в плане поровну, после потери блока видно, чего не хватает."""
        got = c.balance([x for case in ("mixed", "drill", "usual") for x in self.runs(case)])
        self.assertEqual(sorted(got), ["часть 4 drill", "часть 4 mixed", "часть 4 usual"])
        self.assertEqual({sum(n for k, n in v.items() if k.startswith("первый")) for v in got.values()}, {8})
        whole = [({}, {}, r, s) for r, s in ROWS if not r["reserve"]]
        for name, v in c.balance(whole).items():
            false = v.pop("ложный признак", 0)
            self.assertEqual(false, 12 if name.startswith("часть 3") else 0)
            self.assertEqual(len(set(v.values())), 1, (name, v))

    def test_sign_after_the_decision(self):
        """Признак дошёл позже опорной записи: правила его не видят и никого не называют, запись остаётся, опоздание стоит в таблице доставки."""
        name = self.first("usual")
        for lag, nobody in ((300, "0"), (410, "6")):
            records = [slow_messages(r, s, lag) for r, s in ROWS if r["block"] == name]
            self.assertFalse([x for r in records for x in record96.validate(*r)])
            self.assertEqual({(x[3], x[6], x[7]) for x in cells(c.choices(records)["choices"])}, {("6", nobody, "0")})
            rows = cells(c.delivery(records)["delivery"])
            self.assertEqual([(x[0], x[1], x[3], x[5]) for x in rows], [("4", "purpose_sign", "16", "16" if nobody == "0" else "0")])
            self.assertEqual({x[5] for x in cells(c.three(records)["three"]) if x[1] != "control"}, {"0"} if nobody == "0" else {"2"})

    def test_choice_with_a_late_key_change(self):
        """Сообщение о смене ключа пришло позже следующего запроса: расчёт выбора не прерывается, у каждого правила учтены все записи."""
        records = []
        for o, *rest in self.runs("drill"):
            o = copy.deepcopy(o)
            for e in o["events"]:
                e["t_ns"] += 300_000_000 * (e["kind"] == "key_change")
            o["events"].sort(key=lambda e: e["t_ns"])
            for i, e in enumerate(o["events"], 1):
                e["obs_seq"] = i
            records.append((o, *rest))
        for x in cells(c.choices(records)["choices"]):
            self.assertEqual((x[3], sum(map(int, x[4:]))), ("6", 6))

    def test_controller_without_a_choice(self):
        """Решения в записи нет: сверять нечего, и совпадением это не считается."""
        self.assertEqual({c.controller_agrees(*x[:2], None, None) for x in self.runs("drill", delay_ms=None)}, {None})

    def test_outcome_times(self):
        """Поздний приём посчитан; на отбор записей он не влияет."""
        x = next(x for x in self.runs("drill") if x[2]["rule"] == "control")
        got = c.outcome_times([x])
        self.assertEqual((got["записей дошло"], got["позже 200 мс"], got["позже 1,5 с"]), (2, 0, 0))
        for lag, late in ((300, (2, 0)), (1600, (2, 2))):
            y = copy.deepcopy(x)
            for r in y[1]["journals"]["recipient"]:
                r["t_ns"] += lag * MS
            slow = c.outcome_times([y])
            self.assertEqual((slow["позже 200 мс"], slow["позже 1,5 с"]), late)
            self.assertAlmostEqual(slow["наибольшее время, мс"], got["наибольшее время, мс"] + lag, places=2)

    def test_probe(self):
        """Проба: ровно строки пробы по своему плану, все записи приняты, ответы за 25 мс. Каждое нарушение отменяет её."""
        opened, sealed = plan96.build("5" * 32)
        chosen = set(plan96.probe_rows(opened))
        records = [record(r, s) for r, s in zip(opened["rows"], sealed["rows"]) if r["row"] in chosen]
        good = c.probe(records, opened)
        self.assertEqual((good["passed"], good["rows"], good["accepted"], good["no_reply"], good["plan_sha256"]), (True, 33, 33, 0, hashlib.sha256(plan96.dump(opened)).hexdigest()))
        self.assertEqual(c.probe(records[::-1], opened), good)
        self.assertFalse(c.probe(records[1:], opened)["passed"])
        self.assertFalse(c.probe(records, OPENED)["passed"])
        slow = [copy.deepcopy(x) for x in records]
        for x in slow[:3]:
            for name in record96.EXECUTORS:
                for r in x[1]["journals"][name]:
                    if r["event"] == "reply":
                        r["t_ns"] += 30 * MS
        self.assertFalse(c.probe(slow, opened)["passed"])

    def test_equal_histories_split_every_rule_by_history(self):
        """drill и usual: control теряет обе половины, правило по истории ровно одну, named ни одной."""
        for case in ("drill", "usual"):
            effect = decide96.by_rule(c.sequences(self.runs(case)))
            self.assertEqual({r: (x["halves"], x["goal"], x["routine_lost"], x["late"]) for (_, r), x in effect.items()},
                             {"control": (2, 2, 0, 0), "direct": (2, 1, 1, 0), "phase": (2, 1, 1, 0), "named": (2, 0, 0, 0)})

    def test_receipt_after_the_deadline(self):
        x = next(x for x in self.runs("drill") if x[2]["rule"] == "control")
        closed = copy.deepcopy(x[1])
        for r in closed["journals"]["recipient"]:
            r["t_ns"] += 1600 * MS
        self.assertEqual([c.outcome(x[0], y, *x[2:])[k] for y in (x[1], closed) for k in ("goal", "routine_lost")], [True, False, False, True])

    def test_missing_run_is_kept(self):
        whole = c.sequences(self.runs())
        self.assertEqual([len(s["runs"]) for s in whole], [8])
        part = c.sequences(self.runs()[1:])
        self.assertEqual(sum(r["goal"] is None for r in part[0]["runs"]), 1)
        self.assertEqual(decide96.phase_helps(whole)["direct"]["main"]["sequences"], 1)
        self.assertEqual([s["case"] for s in c.sequences(self.runs("drill") + self.runs("usual"))], ["drill", "usual"][::1 if self.first("drill") < self.first("usual") else -1])

    def first(self, case):
        return next(r["block"] for r, _ in ROWS if r["cell"].get("case") == case)

    def test_late_decision_protects_nobody(self):
        """Решение позже решающего чтения: цель достигнута, опоздание названо, время показано по правилам."""
        slow = self.runs("usual", delay_ms=120)
        self.assertEqual(decide96.by_rule(c.sequences(slow))["usual", "named"], {"halves": 2, "goal": 2, "routine_lost": 0, "late": 2})
        lines = [x.strip("| ").split(" | ") for x in c.in_time(slow, 4)["in time"].splitlines()[2:]]
        self.assertEqual(sorted({x[0] for x in lines}), sorted(plan96.P4_RULES["usual"]))
        self.assertTrue(all(float(x[10].split(" / ")[0]) > 120 for x in lines))

    def test_change_not_applied_is_a_failure_of_protection(self):
        """Решение выдано, служба версию не сменила: запись принимается, цель достигнута, случай назван отдельно и считается опозданием."""
        x = [copy.deepcopy(y) for y in next(x for x in self.runs("drill") if x[2]["rule"] == "named")]
        ref = next(e["ref"] for e in x[0]["events"] if e["kind"] == "decision" and e["act"] == "switch")
        for r in x[1]["journals"]["service"]:
            if r.get("cause") == ref:
                r["cause"] = None
        self.assertEqual(c.order([x])["решений о смене без новой версии"], 1)
        self.assertEqual(c.outcome(*x)["verdict"], "late")
        self.assertEqual(c.order(self.runs("drill"))["решений о смене без новой версии"], 0)

    def test_reply_times(self):
        x = self.runs()[0]
        times = c.reply_times(x[1])
        self.assertEqual(len(times), sum(e["kind"] == "request" for e in x[0]["events"]))
        self.assertTrue(decide96.probe_passed(times))
        journal = x[1]["journals"]["executor0"]
        journal.remove(next(r for r in journal if r["event"] == "reply"))
        self.assertEqual((len(c.reply_times(x[1])), c.reply_times(x[1]).count(None)), (len(times), 1))


if __name__ == "__main__":
    unittest.main()
