"""Проверки plan96. Испорченный план каждый раз заново получает верные отпечатки: проверка обязана найти саму порчу."""
import contextlib
import copy
import hashlib
import inspect
import io
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import plan96 as p

number = lambda text: hashlib.sha256(text.encode()).hexdigest()
SEED = number("test-plan96")
OPEN, SEALED = p.build(SEED)


class Plan(unittest.TestCase):
    def setUp(self):
        self.o, self.s = copy.deepcopy(OPEN), copy.deepcopy(SEALED)

    def pairs(self, part):
        """Строки основной части: открытая и закрытая."""
        return [(r, s) for r, s in zip(self.o["rows"], self.s["rows"]) if r["part"] == part and not r["reserve"]]

    def rejected(self, code):
        for r, s in zip(self.o["rows"], self.s["rows"]):
            r["commit"] = p.commit(s)
        self.o["sealed_sha256"] = hashlib.sha256(p.dump(self.s)).hexdigest()
        self.assertIn(code, p.check(self.o, self.s))


class Good(Plan):
    def test_accepted_for_many_seeds(self):
        for k in range(20):
            self.assertEqual(p.check(*p.build(number(str(k)))), {})

    def test_counts(self):
        rows = OPEN["rows"]
        self.assertEqual(Counter(r["part"] for r in rows if not r["reserve"]), p.ROWS)
        self.assertEqual(p.ROWS, {1: 264, 2: 288, 3: 384, 4: 512})
        self.assertEqual(Counter(r["part"] for r in rows if r["reserve"]), p.RESERVE)
        blocks = Counter(r["part"] for r in rows if r["position"] == 1 and not r["reserve"])
        self.assertEqual((blocks[2], blocks[3], blocks[4]), (48, 192, 64))
        cases = Counter((r["cell"]["case"], r["rule"]) for r, s in self.pairs(4))
        self.assertEqual(cases, {(c, x): 64 if c == "mixed" else 32 for c in p.P4_CASE for x in p.P4_RULES[c]})
        types = Counter((r["cell"]["move"], p.flat(r, s)[".type"]) for r, s in self.pairs(2))
        self.assertEqual(types, Counter({(move, t): 24 for move in p.P2_MOVE for t in p.TYPES[move]}))
        kinds = Counter((p.reference(r), r["cell"]["lookup"]) for r, s in self.pairs(1))
        self.assertEqual(kinds, {(False, "always"): 108, (False, "cached"): 108, (True, "always"): 24, (True, "cached"): 24})
        self.assertEqual(sum(s["sign"]["wrong"] for r, s in self.pairs(3)), 48)

    def test_short_seed_is_refused(self):
        for seed in ("7", "ab" * 15, "не число" * 8, ""):
            with self.assertRaises(ValueError):
                p.build(seed)
        p.build("ab" * 16)

    def test_seed_of_two_parties(self):
        """Общее число зависит от обоих чисел; файл с концами строк CRLF остаётся тем же планом."""
        a, b = number("keeper"), number("other")
        self.assertEqual(p.joint(a, b), hashlib.sha256(f"{a}|{b}".encode()).hexdigest())
        self.assertEqual(p.joint(a.upper(), b), p.joint(a, b))
        self.assertEqual(len({p.joint(x, y) for x in (a, b, number("z")) for y in (a, b, number("z"))}), 9)
        for bad in ((a, "7"), ("", b)):
            with self.assertRaises(ValueError):
                p.joint(*bad)
        with tempfile.TemporaryDirectory() as d:
            files = [str(Path(d) / n) for n in ("o.json", "s.json")]
            args = ["--out", files[0], "--sealed-out", files[1], "--seed", a, "--other", b]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(p.main(args), 0)
                self.assertEqual(Path(files[0]).read_bytes(), p.dump(p.build(p.joint(a, b))[0]))
                for f in files:
                    Path(f).write_bytes(Path(f).read_bytes().replace(b"\n", b"\r\n"))
                self.assertEqual(p.main(["--check", *args]), 0)
                self.assertEqual(p.main(["--check", *args[:-1], number("z")]), 1)

    def test_open_part_does_not_depend_on_the_sealed_part(self):
        """Кто знает программу и всю открытую часть, видит то же самое при любой закрытой части."""
        strip = lambda o: [{k: v for k, v in r.items() if k != "commit"} for r in o["rows"]]
        heads, rows = Counter(), [i for i, r in enumerate(OPEN["rows"]) if r["part"] > 2 and r["position"] == 1]
        for k in range(60):
            o, s = p.build(SEED, sealed_seed=number(f"other{k}"))
            self.assertEqual(strip(o), strip(OPEN))
            heads.update(i for i in rows if s["rows"][i]["purpose"][0] == p.TRAINING)
        self.assertTrue(all(8 <= heads[i] <= 52 for i in rows))        # каждая монета принимает оба значения

    def test_twins(self):
        """Строки основной части с одинаковыми открытыми условиями и местом делятся поровну по скрытому значению."""
        hidden = {1: lambda s: s["role"][0], 2: lambda s: p.PURPOSES[any(w.get("new_after_pause") is not None and max(w["stages"]) for w in s["work"])],
                  3: lambda s: s["purpose"][0], 4: lambda s: s["purpose"][0]}
        for part, value in hidden.items():
            groups = {}
            for r, s in self.pairs(part):
                key = p.canonical([r["cell"], r["first"], r["services"], r["position"], r["rule"], r["half"], r["block"].split(".")[0]])
                groups.setdefault(key, []).append(value(s))
            for g in groups.values():
                self.assertEqual(sorted(Counter(g).values()), [len(g) // 2] * 2)

    def test_reference_pair_differs_only_by_the_lookup(self):
        blocks = {}
        for r, s in zip(self.o["rows"], self.s["rows"]):
            if p.reference(r):
                blocks.setdefault(r["block"], []).append((r, s))
        self.assertEqual({len(b) for b in blocks.values()}, {2})
        for (a, x), (b, y) in blocks.values():
            self.assertEqual({a["cell"].pop("lookup"), b["cell"].pop("lookup")}, set(p.P1_LOOKUP))
            self.assertEqual([a[k] for k in ("cell", "first", "services")], [b[k] for k in ("cell", "first", "services")])
            self.assertEqual([x["seeds"][k] for k in ("script", "jitter")], [y["seeds"][k] for k in ("script", "jitter")])
            self.assertEqual((x["role"], x["work"], x["purpose"]), (y["role"], y["work"], y["purpose"]))
            self.assertNotEqual(x["seeds"]["loss"], y["seeds"]["loss"])

    def test_file_is_reproducible(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d) / "a.json", Path(d) / "b.json"
            run = lambda *x: subprocess.run([sys.executable, "-B", str(ROOT / "plan96.py"), "--out", str(a), "--sealed-out", str(b), *x], capture_output=True).returncode
            self.assertEqual(run("--seed", SEED), 0)
            self.assertEqual([a.read_bytes(), b.read_bytes()], [p.dump(OPEN), p.dump(SEALED)])
            self.assertNotIn(b"\r", a.read_bytes() + b.read_bytes())
            self.assertEqual([run("--check"), run("--check", "--seed", SEED), run("--check", "--seed", number("x"))], [0, 0, 1])
            b.write_bytes(b.read_bytes().replace(b'"wrong": false', b'"wrong": true', 1))
            self.assertEqual(run("--check"), 1)

    def test_no_seeds_in_the_open_part(self):
        text = p.dump(OPEN).decode()
        for s in SEALED["rows"]:
            self.assertFalse(any(v in text for v in (*s["seeds"].values(), s["salt"])))
        self.assertNotIn(SEED, text)


class Bad(Plan):
    def test_purpose_in_an_open_row(self):
        self.o["rows"][5]["purpose"] = self.s["rows"][5]["purpose"]
        self.rejected("закрытое в открытом")

    def test_purpose_under_another_name(self):
        for r, s in self.pairs(3):
            r["cell"]["hint"] = int(s["purpose"][0] == p.TRAINING)
        self.rejected("строение")

    def test_purpose_as_a_value(self):
        self.o["rows"][5]["cell"]["pauses"] = "training"
        self.rejected("закрытое в открытом")

    def test_first_names_the_dangerous_work(self):
        for r, s in self.pairs(4):
            r["first"] = s["purpose"].index(p.TRAINING)
        self.rejected("подсказка")

    def test_first_names_the_studied(self):
        for part in (1, 2):
            self.setUp()
            for r, s in self.pairs(part):
                r["first"] = s["role"].index(p.STUDIED)
            self.rejected("подсказка")

    def test_position_names_the_type(self):
        """Во всех блоках части 2 типы стоят в одном порядке."""
        rows = self.pairs(2)
        for k, (r, s) in enumerate(rows):
            for name in ("purpose", "role", "work"):
                s[name] = copy.deepcopy(rows[k % 6][1][name])
        self.rejected("подсказка")

    def test_one_coin_flipped(self):
        a, b = [s for r, s in self.pairs(3)][:2]
        for name in ("purpose", "work"):
            a[name], b[name] = b[name], a[name]
        self.rejected("подсказка")

    def test_same_purpose_in_both_halves(self):
        a, b = [s for r, s in self.pairs(3)][:2]
        b["purpose"], b["work"] = a["purpose"], a["work"]
        self.rejected("половины")

    def test_old_sign_equals_the_purpose(self):
        for r, s in self.pairs(3):
            s["sign"]["stale"] = list(s["purpose"])
        self.rejected("признак")

    def test_regular_step_follows_the_cell(self):
        for r, s in self.pairs(1):
            if not p.reference(r):
                r["cell"]["regular_step_ms"] = r["cell"]["step_ms"]
        self.rejected("ячейки")

    def test_lookup_follows_the_step(self):
        for r, s in self.pairs(1):
            if not p.reference(r):
                r["cell"]["lookup"] = p.P1_LOOKUP[r["cell"]["step_ms"] == 80]
        self.rejected("ячейки")

    def test_reference_pair_with_other_seeds(self):
        next(s for r, s in self.pairs(1) if p.reference(r))["seeds"]["jitter"] = number("z")[:32]
        self.rejected("начальные числа")

    def test_reference_pair_with_another_start(self):
        r = next(r for r, s in self.pairs(1) if p.reference(r))
        r["first"] = 1 - r["first"]
        self.rejected("опорная пара")

    def test_rule_order(self):
        for r, s in self.pairs(4):
            r["rule"] = p.P4_RULES[r["cell"]["case"]][(r["position"] - 1) % 4]
        self.rejected("порядок правил")

    def test_equal_histories_need_the_second_starter_last(self):
        for r, s in self.pairs(4):
            if r["cell"]["case"] == "drill":
                r["cell"]["last_speaker"] = r["first"]
        self.rejected("равная история")

    def test_true_sign_only_for_named(self):
        for r, s in self.pairs(4):
            if r["rule"] == "control":
                s["sign"]["says"] = list(s["purpose"])
        self.rejected("признак")

    def test_other_damage(self):
        def salt(): self.s["rows"][3]["salt"] = "00"
        def seed(): self.s["rows"][3]["seeds"]["script"] = "0" * 8
        def repeat(): self.s["rows"][3]["seeds"]["loss"] = self.s["rows"][4]["seeds"]["loss"]
        def halves(): self.pairs(3)[0][1]["seeds"]["jitter"] = number("z")[:32]
        def stage(): self.pairs(3)[0][1]["work"][0]["target_stage"] = 4
        def name(): self.pairs(3)[0][0]["block"] = self.pairs(3)[1][0]["block"] = "w1.p3.777"
        for damage, code in ((salt, "соль"), (seed, "начальные числа"), (repeat, "начальные числа"), (halves, "начальные числа"), (stage, "этап"), (name, "блок")):
            self.setUp()
            damage()
            self.rejected(code)

    def test_commitment(self):
        self.s["rows"][0]["purpose"].reverse()
        self.assertIn("отпечаток", p.check(self.o, self.s))


class Reserve(Plan):
    def test_whole_block_with_the_same_conditions(self):
        first = {}
        for r in OPEN["rows"]:
            if not p.reference(r):
                first.setdefault(r["block"], r)
        failed = {}
        for part in (1, 2, 3, 4):
            failed[self.pairs(part)[-1][0]["block"]] = "оборван журнал"
        out = p.substitute(OPEN, failed)
        self.assertEqual({x["block"] for x in out}, set(failed))
        for x in out:
            self.assertTrue(first[x["by"]]["reserve"])
            self.assertEqual(p.reserve_key(first[x["by"]]), p.reserve_key(first[x["block"]]))
            again = p.substitute(OPEN, {x["block"]: "оборван журнал", x["by"]: "оборван журнал"})
            self.assertNotIn(x["by"], [y["by"] for y in again])
        with self.assertRaises(ValueError):
            p.substitute(OPEN, {next(iter(failed)): " "})

    def test_only_the_plan_and_the_reason_are_used(self):
        self.assertEqual(list(inspect.signature(p.substitute).parameters), ["opened", "failed"])


class Loss(unittest.TestCase):
    seed = SEALED["rows"][0]["seeds"]["loss"]

    def test_mask(self):
        self.assertEqual(list(inspect.signature(p.loss_mask).parameters), ["seed", "kind", "rate", "copy", "count"])
        for kind, rates in p.LOSS.items():
            low, high = (p.loss_mask(self.seed, kind, r, 1, 20000) for r in rates)
            self.assertEqual(low, p.loss_mask(self.seed, kind, rates[0], 1, 20000))
            self.assertEqual(low[:50], p.loss_mask(self.seed, kind, rates[0], 1, 50))
            self.assertTrue(all(b for a, b in zip(low, high) if a))
            for mask, rate in ((low, rates[0]), (high, rates[1])):
                self.assertAlmostEqual(sum(mask) / 20000, rate, delta=0.015)
        masks = {tuple(p.loss_mask(self.seed, "receipt", 0.25, c, 200)) for c in range(1, 6)} | {tuple(p.loss_mask(self.seed, "fact", 0.10, 1, 200))}
        self.assertEqual(len(masks), 6)

    def test_other_values_are_refused(self):
        for bad in (("receipt", 0.3, 1), ("fact", 0.02, 6), ("fact", 0.02, 0)):
            with self.assertRaises(ValueError):
                p.loss_mask(self.seed, *bad, 10)


if __name__ == "__main__":
    unittest.main()
