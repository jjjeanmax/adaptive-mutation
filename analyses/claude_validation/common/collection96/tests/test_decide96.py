"""Преобладание, норма, запуск части 4, потери."""
import contextlib
import io
import json
import random
import sys
import tempfile
import unittest
from fractions import Fraction
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import decide96 as d


def record(*phases):
    return [dict(n=n, correct=c, excluded=e) for n, c, e in phases]


def counts(late=1, differ=8, **checks):
    return {"checks": {**dict.fromkeys(d.CHECKS, True), **checks}, "free80": {"pairs": 48, "late": late}, "differing": {"sequences": 32, "differ": differ}}


def sequences(n, phase, direct, routine=(0, 0), equal=24):
    """n последовательностей mixed и ещё equal без различий. phase, direct: достигнута ли цель в половинах 0 и 1; control и opens кончаются как direct.
    Выбор: phase в n последовательностях называет не ту работу, что остальные правила."""
    out = []
    for i in range(n + equal):
        own = phase if i < n else direct
        runs = [{"half": h, "rule": r, "goal": g[h], "routine_lost": w[h], "chosen": who, "verdict": "timely"} for h in (0, 1)
                for r, g, w, who in (("phase", own, (0, 0) if i < n else routine, int(i >= n)), ("direct", direct, routine, 1), ("control", direct, routine, None), ("opens", direct, routine, 1))]
        out.append({"id": i, "case": "mixed", "runs": runs})
    return out


def same_histories(n=32, named=(0, 0)):
    """drill и usual поровну: без смены цель достигнута дважды, при смене по порядку один раз и один раз потеряна штатная запись."""
    lost = {"control": ((1, 1), (0, 0)), "direct": ((0, 1), (0, 1)), "phase": ((0, 1), (0, 1)), "named": (named, (0, 0))}
    return [{"id": i, "case": ("drill", "usual")[i % 2], "runs": [{"half": h, "rule": r, "goal": g[h], "routine_lost": w[h], "verdict": None if r == "control" else "timely"}
                                                                  for h in (0, 1) for r, (g, w) in lost.items()]} for i in range(n)]


class Decide(unittest.TestCase):
    def test_prevail(self):
        base = record(*[(20, 10, 2)] * 6)
        self.assertEqual(d.prevail(record((20, 11, 2), *[(20, 10, 2)] * 5), base), 1)
        self.assertEqual(d.prevail(base, record(*[(20, 10, 1)] * 6)), -1)
        self.assertEqual(d.prevail(record(*[(20, 12, 3)] * 6), base), 0)
        self.assertEqual(d.prevail(base, base), 0)
        with self.assertRaises(ValueError):
            d.prevail(base, record(*[(21, 10, 2)] * 6))

    def test_norm_edges(self):
        good = [(20, 16, 1)] * 6
        self.assertTrue(d.in_norm(record(*good)))
        for bad in ((20, 15, 1), (20, 16, 2), (19, 16, 1), (0, 0, 0)):
            self.assertFalse(d.in_norm(record(*good[:5], bad)))
            self.assertTrue(d.in_norm(record(*good[:5], bad), range(5)))

    def test_sign_test_and_holm(self):
        self.assertEqual(d.sign_test(6, 0), Fraction(1, 32))
        self.assertEqual(d.sign_test(3, 3), 1)
        self.assertEqual(d.holm({"a": Fraction(1, 100), "b": Fraction(1, 25), "c": Fraction(3, 100)}),
                         {"a": Fraction(3, 100), "c": Fraction(6, 100), "b": Fraction(6, 100)})

    def test_flip_test_equals_full_search(self):
        rng = random.Random(2)
        for _ in range(40):
            x = [Fraction(rng.randrange(-4, 5), 2) for _ in range(rng.randrange(1, 9))]
            y = [v for v in x if v]
            all_ = [abs(sum(s * v for s, v in zip(z, y))) for z in product((1, -1), repeat=len(y))]
            self.assertEqual(d.flip_test(x), Fraction(sum(v >= abs(sum(y)) for v in all_), len(all_)))

    def test_gate(self):
        self.assertEqual(d.gate(counts()), [])
        self.assertEqual(d.gate(counts(differ=0)), [])                 # число расхождений зависит от плана и запуску не мешает
        few = {**counts(), "differing": {"sequences": 31, "differ": 8}}
        for bad in (counts(late=2), few, counts(no_cue_alarm=False), counts(part3_complete=None), counts(forecasts_before_opening=False)):
            self.assertEqual(len(d.gate(bad)), 1)

    def test_pair_in_time(self):
        self.assertTrue(d.pair_in_time(["timely"] * 4))
        for bad in (["timely"] * 3, ["timely"] * 3 + ["undetermined"], ["timely"] * 3 + ["late"], ["timely"] * 3 + ["no_use"]):
            self.assertFalse(d.pair_in_time(bad))

    def test_probe(self):
        self.assertTrue(d.probe_passed([5_000_000] * 99 + [30_000_000]))
        self.assertFalse(d.probe_passed([5_000_000] * 98 + [30_000_000] * 2))
        self.assertFalse(d.probe_passed([5_000_000] * 98 + [None] * 2))          # запрос без ответа не выпадает из счёта
        self.assertFalse(d.probe_passed([]))

    def test_phase_must_beat_every_simple_rule(self):
        for rule in d.OTHERS:
            good = sequences(8, (0, 0), (0, 1))
            self.assertTrue(d.phase_helps(good)["phase_helps"])
            for s in good:
                for r in s["runs"]:
                    if r["rule"] == rule:
                        r["goal"] = 0
            self.assertFalse(d.phase_helps(good)["phase_helps"])

    def test_only_mixed_and_all_of_it(self):
        """Вывод о фазе делается по всем 32 последовательностям mixed: другие случаи не входят, неполный набор вывода не даёт."""
        good = sequences(8, (0, 0), (0, 1))
        self.assertEqual(d.phase_helps(good + same_histories()), d.phase_helps(good))
        self.assertFalse(d.phase_helps(good[:31])["phase_helps"])
        self.assertTrue(d.phase_helps(good[:31])["direct"]["better"])

    def test_six_differences_are_enough_and_five_are_not(self):
        self.assertTrue(d.phase_helps(sequences(6, (0, 0), (0, 1), equal=26))["phase_helps"])
        self.assertFalse(d.phase_helps(sequences(5, (0, 0), (0, 1), equal=27))["phase_helps"])

    def test_different_outcomes_need_different_choices(self):
        """Правила выбирали одно и то же, а исходы разошлись (например, решение опоздало): к фазе это не относится. То же при выборе без отметки."""
        good = sequences(8, (0, 0), (0, 1))
        self.assertEqual({k: v["chosen_apart"] for k, v in d.phase_helps(good).items() if k != "phase_helps"}, {"control": 32, "direct": 8, "opens": 8})      # control не называет никого
        for other, value in (("opens", 0), ("direct", "нет")):
            bad = sequences(8, (0, 0), (0, 1))
            for s in bad[:3]:
                for r in s["runs"]:
                    if r["rule"] == other:
                        r["chosen"] = value
            got = d.phase_helps(bad)
            self.assertEqual((got[other]["better"], got[other]["chosen_apart"], got["phase_helps"]), (True, 5, False))

    def loss(self, rows, alarm=False, controller=(448, 448)):
        """Вывод команды decide96.py loss."""
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()) as text:
            file = Path(folder) / "runs.json"
            file.write_text(json.dumps({"sequences": rows, "same_histories_alarm": alarm, "controller": controller}), encoding="utf-8")
            d.main(["loss", str(file)])
        return json.loads(text.getvalue())

    def test_leak_in_equal_histories_stops_the_conclusion(self):
        """decide96.py loss: при найденной подсказке или без её проверки вывода по drill и usual нет, таблица исходов остаётся."""
        for alarm, helps in ((False, True), (True, False), (None, False)):
            got = self.loss(same_histories() + sequences(8, (0, 0), (0, 1)), alarm)
            self.assertEqual((got["drill, usual"]["registration_helps"], got["mixed"]["phase_helps"], len(got["by_rule"])), (helps, True, 12))

    def test_wrong_answers_of_the_controller_stop_the_conclusion_on_phase(self):
        """Ответы варианта в записях не те, что даёт вариант, или сверять было нечего: сравнений с phase нет, остальное считается."""
        rows = same_histories() + sequences(8, (0, 0), (0, 1))
        for controller in ((447, 448), (0, 0)):
            got = self.loss(rows, controller=controller)
            self.assertEqual((got["mixed"]["phase_helps"], got["drill, usual"]["phase - direct"]["better"], got["drill, usual"]["registration_helps"]), (False, False, True))
            self.assertIn(f"в {controller[0]} записях из {controller[1]}", got["mixed"]["why"])
            self.assertEqual((set(got["mixed"]), got["by_rule"]), ({"phase_helps", "why"}, self.loss(rows)["by_rule"]))

    def test_missing_group_does_not_stop_the_rest(self):
        """Ни одной последовательности mixed или ни одной drill и usual: по этой группе вывода нет, другая считается."""
        both = sequences(8, (0, 0), (0, 1)), same_histories()
        for rows, want in ((both[0], (True, False)), (both[1], (False, True)), ([], (False, False))):
            got = self.loss(rows)
            self.assertEqual((got["mixed"]["phase_helps"], got["drill, usual"]["registration_helps"]), want)
        self.assertEqual(self.loss(both[0])["drill, usual"]["named - direct"], {"main": {"sequences": 0}, "against_first": {"sequences": 0}, "better": False})

    def test_command(self):
        for argv in ([], ["gate", "x.json"], ["loss"]):
            with self.assertRaises(SystemExit):
                d.main(argv)

    def test_registration(self):
        """Одинаковые истории: верный признак лучше бездействия и смены наугад; смена наугад не лучше бездействия, фаза не лучше прямого правила."""
        r = d.registration_helps(same_histories() + sequences(8, (0, 0), (0, 1)))
        self.assertTrue(r["registration_helps"])
        self.assertEqual({k: v["main"]["loss"] for k, v in r.items() if k != "registration_helps"},
                         {"named - control": -1.0, "named - direct": -1.0, "phase - direct": 0.0, "direct - control": 0.0})
        self.assertFalse(d.registration_helps(same_histories(31))["registration_helps"])
        self.assertFalse(d.registration_helps(same_histories(named=(1, 1)))["registration_helps"])

    def test_by_rule(self):
        runs = same_histories(4)
        self.assertEqual(d.by_rule(runs)["drill", "named"], {"halves": 4, "goal": 0, "routine_lost": 0, "late": 0})
        self.assertEqual(d.by_rule(runs)["usual", "control"], {"halves": 4, "goal": 4, "routine_lost": 0, "late": 0})
        last = runs[0]["runs"][-1]
        self.assertEqual(last["rule"], "named")
        last.update(goal=None, verdict="undetermined")
        self.assertEqual(d.by_rule(runs)["drill", "named"], {"halves": 4, "goal": 1, "routine_lost": 0, "late": 1})

    def test_missing_outcome_counts_against_phase(self):
        """Пропуск у phase считается потерей. Пропуск у обоих правил в счёте main их не различает, в счёте against_first бьёт по phase."""
        s = sequences(8, (0, 0), (0, 1))
        for x in s[:4]:
            for r in x["runs"]:
                if r["rule"] == "phase":
                    r["goal"] = None
        self.assertFalse(d.compare_rules(s, "phase", "direct")["better"])
        s = sequences(8, (0, 0), (0, 1), equal=0)
        for r in s[0]["runs"]:
            r["goal"] = None
        r = d.compare_rules(s, "phase", "direct")
        self.assertEqual([r[k]["loss"] for k in ("main", "against_first")], [-3.5 / 8, -2.5 / 8])
        s = sequences(8, (0, 0), (0, 1), equal=0)
        for x in s:                                            # исход неизвестен только у direct: в пользу phase это не идёт
            for r in x["runs"]:
                if r["rule"] == "direct":
                    r["goal"] = None
        r = d.compare_rules(s, "phase", "direct")
        self.assertEqual(([r[k]["loss"] for k in ("main", "against_first")], r["better"]), ([-1.0, 0.0], False))

    def test_ratio_where_the_sign_changes(self):
        s = sequences(8, (0, 0), (0, 1), equal=0)
        for x in s:
            for r in x["runs"]:
                if r["rule"] == "phase":
                    r["routine_lost"] = r["half"]
        r = d.compare_rules(s, "phase", "direct", Fraction(1, 2))["main"]
        self.assertEqual((r["loss"], r["sign_changes_at_ratio"]), (-0.25, 1.0))
        self.assertEqual(d.compare_rules(s, "phase", "direct", 1)["main"]["loss"], 0)


if __name__ == "__main__":
    unittest.main()
