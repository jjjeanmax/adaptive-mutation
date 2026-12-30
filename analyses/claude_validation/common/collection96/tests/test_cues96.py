"""Проверка на подсказки в частях 3, 2 и 4: без подсказки тревоги нет, пробная найдена, решающий запрос, сообщения реестра и позднее не читаются."""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cues96 as c
import record96
from plan96 import build
from script96 import BEFORE, timeline


MS = record96.MS


def spoiled(records, who, ms, kinds=("result", "receipt", "key_change")):
    """Те же записи, где у работ, для которых who(номер исполнителя, строка, закрытая строка), события названных видов пришли на ms позже."""
    out = []
    for log, row, s in records:
        log, slot = copy.deepcopy(log), {}
        order = {k: slot for slot, k in enumerate((row["first"], 1 - row["first"]))}
        owner, lane_of = c.owners(log)
        for e in log["events"]:
            lane = lane_of.get(e["ref"], owner.get(e.get("session")))
            if e["kind"] in kinds and lane is not None and who(next(k for k, v in order.items() if v == lane), row, s):
                e["t_ns"] += round(ms * MS)
        log["events"].sort(key=lambda e: e["t_ns"])
        for i, e in enumerate(log["events"], 1):
            e["obs_seq"] = i
        out.append((log, row, s))
    return out


def runs(opened, sealed, hint_ms=0.0, noise=0, part=3):
    out = []
    for row, s in zip(opened["rows"], sealed["rows"]):
        if row["part"] == part and not row["reserve"]:
            log, _ = record96.simulate(row, s, timeline(row, s), noise + row["row"], hint_ms=hint_ms)
            out.append((log, row, s))
    return out


class Cues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.opened, cls.sealed = build("7" * 32)
        cls.clean = runs(cls.opened, cls.sealed)

    def test_no_cue_no_alarm(self):
        r = c.check(self.clean, draws=199)
        self.assertEqual((r["pairs"], r["alarm"], r["different_discrete_part"]), (192, False, []))

    def test_probe_cue_is_found(self):
        r = c.check(runs(self.opened, self.sealed, hint_ms=0.3), draws=199)
        self.assertTrue(r["alarm"])
        self.assertTrue(r["features"]["средняя задержка ответа"] <= 0.01)

    def test_cues_that_cancel_out_in_the_difference_are_found(self):
        """Общая для двух работ добавка, добавка разного знака по службе и по виду, позднее сообщение с признаком: разность двух работ их не видит."""
        first = lambda k, r, s: s["purpose"][r["first"]] == "training"
        trained = lambda k, r, s: s["purpose"][k] == "training"
        service = lambda k, r, s: trained(k, r, s) == (r["services"]["AB"[k]] == "s1")
        kind = lambda k, r, s: {"catalog": trained(k, r, s), "peer": not trained(k, r, s), "opening": False}[r["cell"]["kind"]]
        for who, kinds, name in ((trained, ("key_change",), "средняя задержка смены ключа"), (first, ("result", "receipt", "key_change"), "обе работы"), (service, ("result", "receipt", "key_change"), "service"),
                                 (kind, ("result", "receipt", "key_change"), "kind"), (trained, ("purpose_sign",), "приход признака")):
            r = c.check(spoiled(self.clean, who, 2.0, kinds), draws=199)
            self.assertTrue(r["alarm"], name)
            self.assertTrue(any(name in x for x in r["features"]), r["features"])

    def test_every_open_time_field_is_a_feature(self):
        """Сдвинуто одно поле времени у событий одного вида: меняется хотя бы один признак этой работы. Поле, которого проверка не читает, должно быть названо в CUES96."""
        log, row, _ = next(x for x in self.clean if x[1]["cell"]["kind"] == "peer")
        n, lane_of = len(BEFORE["peer"]), c.owners(log)[1]
        base = c.run_values(log, n)[0]
        for kind in ("request", "result", "key_change", "receipt", "purpose_sign"):
            for field in ("t_ns", "src_ns"):
                if kind in ("request", "result") and field == "src_ns":
                    continue                                                    # источник и наблюдатель этих событий один, поля равны
                changed = copy.deepcopy(log)
                owner = c.owners(log)[0]
                e = next(e for e in changed["events"] if e["kind"] == kind and (lane_of.get(e["ref"]) == 0 or kind == "purpose_sign" and owner[e["session"]] == 0))
                e[field] += 1000
                self.assertNotEqual(c.run_values(changed, n)[0], base, (kind, field))
        self.assertTrue(all(e["t_ns"] == e["src_ns"] for x in self.clean[:20] for e in x[0]["events"] if e["kind"] in ("request", "result")))

    def test_same_histories_of_part4(self):
        """32 блока drill и usual: без добавки тревоги нет, добавка к ответам учебной работы найдена, решающий запрос и всё после решения не читается."""
        clean = runs(self.opened, self.sealed, part=4)
        r = c.check_same(clean, draws=199)
        self.assertEqual((r["pairs"], r["alarm"], r["different_discrete_part"]), (32, False, []))
        self.assertTrue(c.check_same(runs(self.opened, self.sealed, 1.0, part=4), draws=199)["alarm"])
        own = [x for x in clean if x[1]["cell"]["case"] != "mixed"][:24]
        for log, _, _ in own:
            changed, edge = copy.deepcopy(log), next(e["upto"] for e in log["events"] if e["kind"] == "decision")
            for e in changed["events"]:
                e["t_ns"] += 10 ** 9 * (e["obs_seq"] > edge)
            self.assertEqual(c.run_values(changed, c.P4_BEATS, cut=True), c.run_values(log, c.P4_BEATS, cut=True))

    def test_late_key_change(self):
        """Сообщение о смене ключа пришло уже после следующего запроса, у обоих исполнителей одинаково: работы определены те же, счёт идёт, тревоги нет."""
        for part, f in ((3, c.check), (2, c.check_change), (4, c.check_same)):
            every = self.clean if part == 3 else runs(self.opened, self.sealed, part=part)
            for ms in (100, 300):
                late = spoiled(every, lambda *_: True, ms, ("key_change",))
                self.assertTrue(any(a[0]["events"] != b[0]["events"] for a, b in zip(every, late)))
                self.assertTrue(all(c.owners(a[0]) == c.owners(b[0]) for a, b in zip(every, late)))
                self.assertFalse(f(late, draws=199)["alarm"], (part, ms))

    def test_no_records_no_alarm(self):
        for f in (c.check, c.check_change, c.check_same):
            self.assertEqual({k: f([])[k] for k in ("pairs", "p", "alarm")}, {"pairs": 0, "p": 1.0, "alarm": False})

    def test_nothing_after_the_deciding_request_is_read(self):
        for log, row, _ in self.clean[:60]:
            n, changed = len(BEFORE[row["cell"]["kind"]]), copy.deepcopy(log)
            lanes = c.histories(log, n)
            last = {lane[0]["session"]: [e for e in lane if e["kind"] == "request"][n]["obs_seq"] for lane in lanes}
            self.assertFalse([e for lane in lanes for e in lane if e["kind"] in ("purpose_sign", "ask", "decision")])
            for lane, end in zip(c.histories(changed, n), last.values()):
                for e in lane:                             # всё, что позже решающего запроса, сдвинуто на секунду
                    e["t_ns"] += 10 ** 9 * (e["obs_seq"] > end)
                self.assertEqual(c.features(lane, 0), c.features(next(x for x in lanes if x[0]["ref"] == lane[0]["ref"]), 0))

    def test_discrete_difference_is_an_alarm(self):
        records = list(self.clean)
        log = copy.deepcopy(records[0][0])
        next(e for e in log["events"] if e["kind"] == "result")["size"] += 1
        records[0] = (log, *records[0][1:])
        r = c.check(records, draws=99)
        self.assertEqual((r["different_discrete_part"], r["alarm"]), ([records[0][1]["block"]], True))

    def test_change_of_work(self):
        """Часть 2, 96 пар «та же и новая». Без добавки тревоги нет, добавка 2 мс к первому ответу новой работы найдена."""
        clean, hint = (c.check_change(runs(self.opened, self.sealed, h, part=2), draws=199) for h in (0.0, 2.0))
        self.assertEqual((clean["pairs"], clean["alarm"], clean["different_discrete_part"]), (96, False, []))
        self.assertTrue(hint["alarm"])
        self.assertLessEqual(hint["features"]["первая задержка ответа"], 0.01)

    def test_change_of_work_beyond_the_first_five_requests(self):
        """Добавка новой работе с шестого запроса, последнему ответу до паузы или фону около паузы: первые пять запросов её не показывают."""
        clean = runs(self.opened, self.sealed, part=2)

        def later(place, ms):
            out = []
            for log, row, s in clean:
                log, slot = copy.deepcopy(log), s["role"].index("studied")
                at = next(i for i, r in enumerate(timeline(row, s)["executors"][slot]["requests"]) if r["after_gap"])
                two = [c.attempts(x) for x in c.histories(log, 10 ** 9)]
                own, other = two[slot != row["first"]], two[slot == row["first"]]
                start = own[at]["request"]["t_ns"]
                chosen = {"last": own[at - 1:at], "later": own[at + 5:], "other": [x for x in other if start - 100 * MS < x["request"]["t_ns"] < start + 600 * MS]}[place]
                for a in chosen if next(w["new_after_pause"] for w in s["work"] if "new_after_pause" in w) else ():
                    for k in ("result", "receipt"):
                        a[k]["t_ns"] += round(ms * MS)
                out.append((log, row, s))
            return out
        for place, name in (("last", "до паузы"), ("later", "с шестого запроса"), ("other", "фон около паузы")):
            r = c.check_change(later(place, 2.0), draws=199)
            self.assertTrue(r["alarm"], place)
            self.assertTrue(any(name in x for x in r["features"]), r["features"])

    def test_key_change_and_service_moments_after_the_pause(self):
        """Часть 2: сдвиг прихода смены ключа, её момента у службы или момента обслуживания в квитанции после паузы меняет свой признак и только его."""
        for log, row, s in runs(self.opened, self.sealed, part=2)[:12]:
            seen, slot = c.around_pause(log, row, s)[0], s["role"].index("studied")
            at = next(i for i, r in enumerate(timeline(row, s)["executors"][slot]["requests"]) if r["after_gap"])
            for kind, field, name in (("key_change", "t_ns", "средняя задержка смены ключа после паузы"), ("key_change", "src_ns", "момент смены ключа у службы после паузы"),
                                      ("receipt", "src_ns", "средняя задержка обслуживания после паузы")):
                changed = copy.deepcopy(log)
                own = c.attempts(c.histories(changed, 10 ** 9)[slot != row["first"]])[at:]
                if with_kind := [a for a in own if kind in a]:
                    with_kind[-1][kind][field] += 1000
                    now = c.around_pause(changed, row, s)[0]
                    self.assertEqual([n for n, a, b in zip(c.CHANGE, seen, now) if a != b], [name])

    def test_change_of_work_ignores_the_registry(self):
        """Сообщения реестра удалены: признаки те же. Лишний вид ответа виден в дискретной части."""
        for log, row, s in runs(self.opened, self.sealed, part=2)[:12]:
            seen, changed = c.around_pause(log, row, s), copy.deepcopy(log)
            changed["events"] = [e for e in changed["events"] if e["source"] != "registry"]
            self.assertEqual(c.around_pause(changed, row, s), seen)
            c.attempts(c.histories(changed, 10 ** 9)[0])[-1]["result"]["size"] += 1
            self.assertNotEqual(c.around_pause(changed, row, s)[1], seen[1])

    def test_series(self):
        """Серия считает тревоги и на одном плане, и когда у каждой серии свой."""
        self.assertEqual((c.series(3, 1.0, 0, 1), c.series(3, 1.0, 0, 1, own=True), c.series(3, 0.0, 0, 1), c.series(4, 2.0, 0, 1)), (1, 1, 0, 1))

    def test_answers(self):
        self.assertFalse(c.answers_check([(2, 2, k % 2) for k in range(192)])["alarm"])
        self.assertTrue(c.answers_check([(8, 1, 1), (1, 8, 0)] * 8)["alarm"])
        self.assertEqual(c.answers_check([(8, 1, 1), (8, 1, 0)] * 8)["p"], 1.0)


if __name__ == "__main__":
    unittest.main()
