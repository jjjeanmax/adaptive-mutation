"""Расчёты объёма: известные значения, прямой перебор, сохранённый файл, согласие с порогами decide96 и с планом."""
import json
import math
import random
import sys
import unittest
from itertools import product
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import decide96
import plan96
import power96 as p
from predict96 import insert


class Power(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = p.compute()

    def test_saved_numbers_and_text(self):
        self.assertEqual(json.loads((HERE / "power96.json").read_text(encoding="utf-8")), self.v)
        text = (HERE / "STATS96.md").read_text(encoding="utf-8")
        self.assertEqual(insert(text, p.tables(self.v)), text)
        self.assertLessEqual(len(text), 16000)

    def test_zero_failures_by_hand(self):
        for n in (24, 48, 96):
            self.assertAlmostEqual(p.upper(0, n), 1 - 0.05 ** (1 / n), 9)
        self.assertEqual(self.v["needed"]["0.95"], [59, 93, 124])

    def test_paired_power_by_full_search(self):
        n, g, l, total = 9, 0.5, 0.1, 0.0
        for x in product((0, 1, 2), repeat=n):
            a, b = x.count(1), x.count(2)
            if a > b and decide96.sign_test(a, b) <= p.ALPHA:
                total += g ** a * l ** b * (1 - g - l) ** (n - a - b)
        self.assertAlmostEqual(p.paired_power(n, g, l, p.ALPHA), total, 9)

    def test_difference_by_drawing(self):
        """Смена действует с вероятностью 0,8, кого бы ни выбрали: верная снимает потерю 1, неверная добавляет вторую."""
        rng, x = random.Random(4), []
        for _ in range(40000):
            u = rng.random()
            right = (1, 1) if u < 0.3 else (0, 0) if u < 0.4 else (1, 0)
            loss = lambda ok: 1 + (-1 if ok else 1) * (rng.random() < 0.8)
            x.append((loss(right[0]) + loss(right[1]) - loss(1) - loss(0)) / 2)
        exact = p.difference(0.3, 0.1, 0.8, 1)
        mean = math.fsum(k * v for k, v in exact.items())
        self.assertAlmostEqual(math.fsum(exact.values()), 1, 9)
        self.assertAlmostEqual(mean, -(0.3 - 0.1) * 0.8, 9)
        self.assertAlmostEqual(sum(x) / len(x), mean, delta=0.02)
        for value, share in exact.items():
            self.assertAlmostEqual(sum(v == value for v in x) / len(x), share, delta=0.01)

    def test_named_power_by_hand(self):
        """Смена действует всегда: named не теряет ничего, direct и control теряют по одной цели или записи на половину, все 32 разности одного знака.
        Смена не действует никогда: различий нет."""
        self.assertEqual((p.named_power(1.0, 50), p.named_power(0.0, 50)), (1.0, 0.0))
        self.assertEqual(sorted(self.v["part4_named"].values(), reverse=True), list(self.v["part4_named"].values()))

    def test_flip_limit_equals_exact_test(self):
        for sizes in ((3, 4, 0, 1), (0, 8, 0, 0), (0, 5, 0, 0), (6, 0, 2, 0)):
            values, best = [k for k, n in enumerate(sizes, 1) for _ in range(n)], None
            for signs in product((1, -1), repeat=len(values)):
                s = sum(a * b for a, b in zip(signs, values))
                if s > 0 and decide96.flip_test([a * b for a, b in zip(signs, values)]) <= 0.05:
                    best = s if best is None else min(best, s)
            self.assertEqual(p.flip_tail(sizes), best)

    def test_simulation_agrees_with_exact(self):
        for exact, drawn in self.v["part4_exact_check"].values():
            self.assertAlmostEqual(exact, drawn, delta=0.03)

    def test_counts_match_plan_and_gate(self):
        self.assertEqual(plan96.ROWS, {1: p.GRID + 48, 2: 3 * p.NEW, 3: 2 * p.PAIRS, 4: 8 * 2 * p.SEQUENCES})
        self.assertEqual(p.HALVES, 2 * p.SEQUENCES)
        self.assertEqual((decide96.FREE80_PAIRS, decide96.SEQUENCES), (p.TIMING_PAIRS, p.SEQUENCES))
        self.assertLessEqual(p.upper(decide96.FREE80_LATE, p.TIMING_PAIRS), 0.10)
        self.assertGreater(p.upper(decide96.FREE80_LATE + 1, p.TIMING_PAIRS), 0.10)
        for k, (rows, kinds) in p.SPARE.items():
            part, blocks, conditions = int(k[-1]), sum(b * c for b, c in kinds), sum(c for _, c in kinds)
            self.assertEqual((rows, rows * blocks, rows * conditions * plan96.SPARES), (plan96.BLOCK[part], plan96.ROWS[part], plan96.RESERVE[part]))

    def test_spare_blocks_by_drawing(self):
        """Сбой 2 % запусков, четыре условия по 8 основных блоков из 8 строк: доля серий, где годных запасных не меньше, чем испорченных."""
        rng, good, n = random.Random(7), 0, 20000
        fails = lambda: rng.random() >= 0.98 ** 8
        for _ in range(n):
            good += all(sum(fails() for _ in range(8)) <= sum(not fails() for _ in range(plan96.SPARES)) for _ in range(4))
        self.assertAlmostEqual(good / n, p.spare_enough(0.02, 8, ((8, 4),)), delta=0.015)


if __name__ == "__main__":
    unittest.main()
