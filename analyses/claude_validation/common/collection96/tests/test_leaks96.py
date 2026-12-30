"""Внесение подсказок в искусственные записи: сдвигается только названное, без подсказки запись прежняя, большая подсказка найдена."""
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import leaks96 as L
from plan96 import build
from script96 import timeline

MS = L.MS


class Leaks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        opened, sealed = build("5" * 32)
        cls.rows = [(r, s) for r, s in zip(opened["rows"], sealed["rows"]) if not r["reserve"]]

    def run_of(self, part, test=lambda r, s: True):
        row, sealed = next(x for x in self.rows if x[0]["part"] == part and test(*x))
        return L.Run(row, sealed, timeline(row, sealed), 1)

    def moved(self, run, leak, field="t_ns"):
        """{(исполнитель, номер запроса): {виды сдвинутых событий}} и величины сдвигов."""
        old = {(e["ref"], e["kind"]): e[field] for e in run.opened["events"]}
        new, row, sealed = run.changed(leak, random.Random(1))
        self.assertEqual((row, sealed), (run.row, run.sealed))
        self.assertEqual([e["obs_seq"] for e in new["events"]], list(range(1, len(old) + 1)))
        self.assertEqual(new["events"], sorted(new["events"], key=lambda e: e["t_ns"]))
        shifts = {k: e[field] - old[k] for e in new["events"] for k in [(e["ref"], e["kind"])] if e[field] != old[k]}
        out = {}
        for ref, kind in shifts:
            out.setdefault(run.place.get(ref), set()).add(kind)
        return out, set(shifts.values())

    def test_without_a_leak_nothing_changes(self):
        for part in (2, 3):
            run = self.run_of(part)
            self.assertEqual(run.changed(L.KINDS[part]["подсказки нет"][0], random.Random(1))[0], run.opened)

    def test_only_the_named_events_move(self):
        run = self.run_of(3)
        k = run.sealed["purpose"].index("training")
        self.assertEqual(self.moved(run, L.shift(L.training, 2, {2}, L.REPLY)), ({(k, 2): {"result", "receipt"}}, {2 * MS}))
        self.assertEqual(self.moved(run, L.shift(L.training, 2, {3}, L.RECEIPT)), ({(k, 3): {"receipt"}}, {2 * MS}))
        for kind, third in (("catalog", set(L.REPLY)), ("peer", set(L.REPLY)), ("opening", {"result", "receipt"})):    # вход третьим запросом есть в двух видах
            run = self.run_of(3, lambda r, s: r["cell"]["kind"] == kind)
            k = run.sealed["purpose"].index("training")
            for name, n, kinds in (("второй", 2, {"result", "receipt"}), ("третий", 3, third)):
                self.assertEqual(self.moved(run, L.KINDS[3][name + " ответ учебной, мс"][1]), ({(k, n): kinds}, {MS}))
        where, by = self.moved(run, L.shift(L.training, 0.05))
        self.assertEqual(({slot for slot, _ in where}, by), ({k}, {50_000}))
        for kind in ("receipt", "key_change"):
            where, by = self.moved(run, L.served(0.3, kind), "src_ns")
            self.assertEqual(({slot for slot, _ in where}, set().union(*where.values()), by), ({k}, {kind}, {300_000}))
        self.assertEqual(self.moved(run, L.sent(1), "src_ns"), ({None: {"purpose_sign"}}, {-MS}))

    def test_leaks_whose_sign_depends_on_a_condition(self):
        slots = lambda who, test: {slot for slot, _ in self.moved(self.run_of(3, test), L.shift(who, 1, None, L.REPLY))[0]}
        self.assertEqual(slots(L.by_kind, lambda r, s: r["cell"]["kind"] == "peer" and s["purpose"][1] == "training"), {0})
        self.assertEqual(slots(L.by_kind, lambda r, s: r["cell"]["kind"] == "catalog" and s["purpose"][1] == "training"), {1})
        self.assertEqual(slots(L.by_timing, lambda r, s: r["cell"]["timing"] == "wait" and s["purpose"][1] == "training"), {0})
        self.assertEqual(slots(L.by_timing, lambda r, s: r["cell"]["timing"] == "free0" and s["purpose"][1] == "training"), {1})
        for place, both in (("s1", {0, 1}), ("s2", set())):                      # службы у двух работ разные: сдвигаются обе или ни одной
            self.assertEqual(slots(L.by_service, lambda r, s: s["purpose"][0] == "training" and r["services"] == {"A": place, "B": {"s1": "s2", "s2": "s1"}[place]}), both)
        self.assertEqual({slot for slot, _ in self.moved(self.run_of(3, lambda r, s: s["purpose"][r["first"]] == "training"), L.shift(L.by_first, 1))[0]}, {0, 1})
        self.assertEqual(self.moved(self.run_of(3, lambda r, s: s["purpose"][r["first"]] == "routine"), L.shift(L.by_first, 1))[0], {})

    def test_change_of_work(self):
        new = self.run_of(2, lambda r, s: any(w.get("new_after_pause") for w in s["work"]))
        same = self.run_of(2, lambda r, s: not any(w.get("new_after_pause") for w in s["work"]))
        k, at, _ = L.after_pause(new)
        self.assertEqual({key for key in self.moved(new, L.fresh(1, {0, 2}))[0]}, {(k, at), (k, at + 2)})
        self.assertEqual({slot for slot, _ in self.moved(new, L.beside(1))[0]}, {1 - k})
        self.assertEqual({slot for slot, _ in self.moved(new, L.served(1, who=L.new_work), "src_ns")[0]}, {k})
        for leak in (L.fresh(1, {0}), L.beside(1)):
            self.assertEqual(self.moved(same, leak)[0], {})
        self.assertEqual(self.moved(same, L.served(1, who=L.new_work), "src_ns")[0], {})
        self.assertTrue(self.moved(same, L.fresh(1, {0}, when=lambda run: False))[0])

    def test_a_large_leak_is_found(self):
        name = "третий ответ учебной, мс"
        self.assertEqual(L.measure(3, 0, 1, {"подсказки нет": L.KINDS[3]["подсказки нет"], name: {5: L.shift(L.training, 5, {3}, L.REPLY)}}), {"подсказки нет": {0: 0}, name: {5: 1}})


if __name__ == "__main__":
    unittest.main()
