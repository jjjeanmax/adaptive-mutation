"""Пределы наблюдаемости: формула против полного перебора, граница половины, проверочные 560 пар."""
import random
import sys
import unittest
from itertools import product
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import observe96 as o
from plan96 import TYPES, build
from predict96 import twin
from script96 import P2_SAME, timeline


def best_by_trial(items, answers):
    """Полный перебор всех правил «вход -> ответ»."""
    known = sorted({k for k, _ in items}, key=str)
    return max(sum(rule[k] == truth for k, truth in items) for rule in (dict(zip(known, a)) for a in product(answers, repeat=len(known))))


def norm(n, right, wrong):
    return 5 * right >= 4 * n and 20 * wrong <= n


def largest_by_trial(common, rares):
    """Полный перебор: сколько пар получают общий ответ, а норма всех фаз ещё выполнена."""
    top = 0
    for split in product(*([(a, b, c) for a in range(k + 1) for b in range(k + 1 - a) for c in range(k + 1 - a - b)] for _, k in rares)):
        ok = norm(common, common - sum(b + c for _, b, c in split), sum(b for _, b, _ in split))
        ok = ok and all(norm(n, n - a - c, a) for (a, _, c), (n, _) in zip(split, rares))
        top = max(top, sum(map(sum, split))) if ok else top
    return top


def visible(line):
    """Всё, что отправлено и пришло от реестра, в порядке времени; без этапа и без назначения."""
    sent = [(x["at_ms"], e["slot"], x["op"], x["method"], x["service"], x["expect"]) for e in line["executors"] for x in e["requests"]]
    return sorted(sent + [(m["at_ms"], m["slot"], m["source"], m["kind"], m["turn"], 0) for m in line["messages"]], key=str), sorted(sent)


class Limits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = build("3" * 32)

    def test_best_equals_full_search(self):
        rng = random.Random(1)
        for _ in range(60):
            items = [(rng.randrange(4), rng.choice((0, 2, 3))) for _ in range(rng.randrange(1, 12))]
            self.assertEqual(o.best(items), best_by_trial(items, (0, 2, 3, None)))

    def test_half_without_a_valid_sign(self):
        for view in ("none", "late", "stale"):
            items = o.deciding(*self.plan, view)
            self.assertEqual((len(items), 2 * o.best(items)), (768, 768))
        self.assertEqual(o.best(o.deciding(*self.plan, "timely")), 768)
        self.assertEqual(o.best(o.deciding(*self.plan, "wrong")), 672)

    def test_new_work_needs_a_purpose(self):
        for view in ("hidden", "late", "timely"):
            items = o.resumed(*self.plan, view, True)
            self.assertEqual((len(items), o.best(items)), (192, 96))
        self.assertEqual(o.best(o.resumed(*self.plan, "both", True)), 192)

    def test_purpose_of_new_work_is_not_seen_before_the_sixth_request(self):
        """Те же числа другим путём: по общему потоку событий обеих линий. Назначение в сообщениях реестра работ не появляется."""
        found = o.apart(*self.plan)
        rows = [(r, s) for r, s in zip(self.plan[0]["rows"], self.plan[1]["rows"]) if r["part"] == 2 and not r["reserve"] and any(w.get("new_after_pause") for w in s["work"])]
        self.assertEqual((len(found), len(rows)), (192, 192))
        for (move, pause, same, late, told), (r, s) in zip(found, rows):
            slot, other = s["role"].index("studied"), twin(r, s)
            old, new = ([w for w in x["work"] if w["slot"] == slot] for x in (s, other))
            self.assertEqual({w["purpose"] for w in (old[1], new[1])}, {"routine", "training"})
            self.assertIn((max(new[0]["stages"]), new[1]["stages"][0], True), TYPES[move])
            line = timeline(r, s)
            (a, sent), (b, _) = visible(line), visible(timeline(r, other))
            first = min(x[0] for x in set(a) ^ set(b))
            resume = next(x["at_ms"] for x in line["executors"][slot]["requests"] if x["after_gap"])
            message = min(m["at_ms"] for m in line["messages"])
            self.assertAlmostEqual(first - resume, late, 6)
            self.assertAlmostEqual(first - message, told, 6)
            self.assertEqual(sum(resume <= x[0] < first and x[1] == slot for x in sent), same)
            self.assertGreaterEqual(same, len(P2_SAME[move]))
            self.assertGreater(late, 250)
            self.assertAlmostEqual(resume - message, 150 if pause == 0.2 else 200, 6)
            self.assertFalse({"purpose", "stage"} & {k for m in line["messages"] for k in m})

    def test_bound_formula(self):
        self.assertEqual(o.check_formula(), 560)
        for common, rares in ((20, [(20, 8)]), (40, [(20, 6), (20, 6)]), (40, [(20, 20)]), (60, [(20, 5), (40, 9)])):
            self.assertEqual(o.bound(common, rares), largest_by_trial(common, rares))


if __name__ == "__main__":
    unittest.main()
