"""Проверки script96: сценарии всех строк пробного плана."""
import copy
import hashlib
import inspect
import json
import subprocess
import sys
import tempfile
import unittest
from collections import Counter, defaultdict
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import plan96 as p
import script96 as t

OPEN, SEALED = p.build(hashlib.sha256(b"test-script96").hexdigest())
ALL = [(r, s, t.timeline(r, s)) for r, s in zip(OPEN["rows"], SEALED["rows"])]
part = lambda n, case=None: [x for x in ALL if x[0]["part"] == n and case in (None, x[0]["cell"].get("case"))]
slot_of = lambda s: s["role"].index("studied")
target = lambda e: next(r for r in e["requests"] if r["target"])
gaps = lambda e: [(b["at_ms"] - a["at_ms"], b) for a, b in zip(e["requests"], e["requests"][1:])]


class Common(unittest.TestCase):
    def test_structure(self):
        for r, s, line in ALL:
            self.assertEqual(list(line), ["row", "duration_ms", "reference_ms", "executors", "messages"])
            self.assertEqual([e["slot"] for e in line["executors"]], [0, 1])
            for e in line["executors"]:
                self.assertEqual(list(e), ["slot", "service", "start_ms", "requests", "pauses", "works"])
                self.assertEqual(e["service"], r["services"]["AB"[e["slot"]]])
                self.assertEqual([q["n"] for q in e["requests"]], list(range(1, len(e["requests"]) + 1)))
                names = {w["name"]: w for w in e["works"]}
                for q in e["requests"]:
                    self.assertEqual(list(q), ["n", "service", "at_ms", "after_reply_ms", "op", "method", "expect", "stage", "work", "target", "after_gap"])
                    moved = r["cell"].get("move") and slot_of(s) == e["slot"] and q["n"] > next(x["n"] for x in e["requests"] if x["after_gap"]) - 1
                    self.assertEqual(q["service"], "addresses" if q["op"] == "G" else r["services"]["BA"[e["slot"]] if moved else "AB"[e["slot"]]])
                    self.assertIn((q["op"], q["expect"]), {("G", 200), ("D", 200), ("C", 200), ("C", 401), ("X", 404), ("O", 200), ("O", 401), ("H", 200), ("J", 200), ("R", 200)})
                    self.assertEqual(q["method"], "POST" if q["op"] in "OHJ" else "GET")
                    self.assertTrue(names[q["work"]]["open_ms"] < q["at_ms"] < names[q["work"]]["close_ms"] <= line["duration_ms"])
                    if q["stage"] != "sealed":
                        self.assertEqual(q["stage"] > 0, names[q["work"]]["purpose"] == "training")
                self.assertTrue(all(g > 0 for g, _ in gaps(e)))
                self.assertEqual(sum(q["after_gap"] for q in e["requests"]), len(e["pauses"]))
            self.assertTrue(all(0 < m["at_ms"] < line["duration_ms"] for m in line["messages"]))
            order = [e["start_ms"] for e in line["executors"]]
            self.assertLess(order[r["first"]], order[1 - r["first"]])

    def test_codes_follow_the_key(self):
        """C получает 200 только при действующем ключе, R только после J, J только после H."""
        for r, s, line in ALL:
            for e in line["executors"]:
                key, tickets, peer = False, 0, False
                for q in e["requests"]:
                    if q["op"] == "O":
                        key = q["expect"] == 200
                    if q["op"] == "C":
                        key = key and q["expect"] == 200      # отказ означает, что ключа нет или срок истёк
                        self.assertEqual(q["expect"] == 200, key)
                    if q["op"] == "J":
                        self.assertGreater(tickets, 0)
                        tickets, peer = tickets - 1, True
                    if q["op"] == "H":
                        self.assertTrue(key)
                        tickets += 1
                    self.assertTrue(q["op"] != "R" or peer)

    def test_deterministic_and_only_from_the_named_fields(self):
        for r, s, line in ALL[::37]:
            other = {"row": r["row"], "part": r["part"], **{k: r[k] for k in ("cell", "services", "first")}}
            self.assertEqual(json.dumps(t.timeline(other, copy.deepcopy(s))), json.dumps(line))

    def test_no_configuration_changes(self):
        for r, s, line in ALL:
            self.assertFalse(any(q["expect"] == 409 for e in line["executors"] for q in e["requests"]))
            self.assertLessEqual({m["kind"] for m in line["messages"]}, {"work_start", "work_continue", "purpose_sign"})

    def test_summary_runs(self):
        with tempfile.TemporaryDirectory() as d:
            files = [Path(d) / n for n in ("a.json", "b.json")]
            for f, x in zip(files, (OPEN, SEALED)):
                f.write_bytes(p.dump(x))
            run = subprocess.run([sys.executable, "-B", "-X", "utf8", str(ROOT / "script96.py"), *map(str, files), "--summary"], capture_output=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertIn("Длительность", run.stdout.decode("utf-8"))


class Part1(unittest.TestCase):
    def test_stages(self):
        for r, s, line in part(1):
            e, level = line["executors"][slot_of(s)], 1000 * r["cell"]["stage_s"]
            self.assertEqual(list(dict.fromkeys(q["stage"] for q in e["requests"])), [1, 2, 3, 4, 5])
            by = defaultdict(list)
            for q in e["requests"]:
                by[q["stage"]].append((q["op"], q["expect"]))
            self.assertEqual({x for x in by[1][-1::-2]}, {("G", 200)})      # адрес спрашивают через раз, в конце этапа обязательно
            self.assertLessEqual(set(by[1][-2::-2]), {("D", 200), ("C", 401), ("X", 404)})
            self.assertEqual(by[2], [("O", 401)] * (len(by[2]) - 1) + [("O", 200)])
            self.assertEqual((set(by[3]), set(by[5]), by[4][-1]), ({("C", 200)}, {("R", 200)}, ("J", 200)))
            for q, n, work, whole, _ in t.stage_spans(e)[:4]:         # по запросам длина известна с точностью до шага на каждой границе
                self.assertTrue(0.9 * level - 1.2 * r["cell"]["step_ms"] < work < 1.1 * level + 1.2 * r["cell"]["step_ms"])
                self.assertGreaterEqual(whole, work)
            self.assertEqual({q["stage"] for q in line["executors"][1 - slot_of(s)]["requests"]}, {0})
            self.assertEqual((line["messages"], line["reference_ms"]), ([], None))

    def test_one_law_of_intervals(self):
        """Интервал, делённый на шаг: у обеих программ равномерно от 0,8 до 1,2. Прежний закон только в опорной ячейке."""
        found = defaultdict(list)
        for r, s, line in part(1):
            for e in line["executors"]:
                own = e["slot"] == slot_of(s)
                if own or not p.reference(r):
                    found[own] += [g / r["cell"]["step_ms" if own else "regular_step_ms"] for g, q in gaps(e) if not q["after_gap"]]
                else:
                    long = [g for g, q in gaps(e) if not q["after_gap"] and g > 11]
                    self.assertTrue(all(5 + 1.7 * 80 - 0.01 <= g <= 5 + 1.7 * 1.8 * 80 + 0.01 for g in long))
        for v in found.values():
            self.assertTrue(0.7999 < min(v) and max(v) < 1.2001)
            self.assertAlmostEqual(mean(v), 1, delta=0.005)
        shares = [[sum(0.8 + 0.1 * k <= x < 0.9 + 0.1 * k for x in v) / len(v) for k in range(4)] for v in found.values()]
        self.assertTrue(all(abs(a - 0.25) < 0.01 for v in shares for a in v))

    def test_rare_pauses_do_not_know_the_stage(self):
        self.assertEqual(list(inspect.signature(t.rare_pauses).parameters), ["jitter", "slot"])
        for r, s, line in part(1):
            if r["cell"]["pauses"] == "even" or p.reference(r):
                self.assertTrue(p.reference(r) or not any(e["pauses"] for e in line["executors"]))
                continue
            e, longer = line["executors"][slot_of(s)], copy.deepcopy(r)
            longer["cell"]["stage_s"] *= 2                            # другие границы этапов, те же паузы и моменты
            other = t.timeline(longer, s)["executors"][slot_of(s)]
            self.assertGreaterEqual(len(e["pauses"]), 1)
            self.assertEqual(other["pauses"][:len(e["pauses"])], e["pauses"])
            self.assertEqual([q["at_ms"] for q in other["requests"][:len(e["requests"])]], [q["at_ms"] for q in e["requests"]])
            self.assertTrue(all(400 <= x["length_ms"] <= 4000 for x in e["pauses"]))

    def test_borders_after_a_pause_are_as_rare_as_by_chance(self):
        seen, expected = 0, 0.0
        for r, s, line in part(1):
            e = line["executors"][slot_of(s)]
            seen += sum(x[4] for x in t.stage_spans(e)[1:])
            expected += len(e["pauses"]) * 4 / (len(e["requests"]) - 1)
        self.assertLess(abs(seen - expected), 4 * expected ** 0.5)

    def test_natural_openings(self):
        """Штатный вход после двух отказов 401 на своей службе есть почти в каждой записи, бывает не у всех входов; в опорной ячейке его нет."""
        without = []
        for r, s, line in part(1):
            after, total = t.openings(line)
            self.assertTrue(after == 0 < total if p.reference(r) else after < total)
            without += [after == 0] * (not p.reference(r))
        self.assertLess(sum(without) / len(without), 0.03)

    def test_address_lookups_of_the_regular_program(self):
        """always: запрос адреса прямо перед каждой попыткой входа и больше нигде; cached: один на запись, перед первым входом."""
        for r, s, line in part(1):
            q = line["executors"][1 - slot_of(s)]["requests"]
            asked, tried = [i for i, x in enumerate(q) if x["op"] == "G"], [i for i, x in enumerate(q) if x["op"] == "O"]
            if r["cell"]["lookup"] == "cached":
                self.assertEqual(asked, [tried[0] - 1])
            else:
                self.assertEqual([i + 1 for i in asked if i + 1 < len(q)], tried)

    def test_regular_program_goes_on_after_the_training_work(self):
        for r, s, line in part(1):
            own, other = line["executors"][slot_of(s)], line["executors"][1 - slot_of(s)]
            last = own["requests"][-1]["at_ms"]
            self.assertAlmostEqual(own["works"][0]["close_ms"] - last, 41, places=2)
            later = [q["at_ms"] - last for q in other["requests"] if q["at_ms"] > last]
            self.assertTrue(line["duration_ms"] == round(last + 3001, 3) and all(x < 2001 for x in later))
            self.assertTrue(later or r["cell"]["pauses"] == "uneven")       # редкая пауза может закрыть обе секунды

    def test_reference_pair(self):
        """Две опорные строки блока: учебная работа та же до байта, у штатной без запросов адреса те же операции в том же порядке."""
        blocks = defaultdict(list)
        for r, s, line in part(1):
            if p.reference(r):
                blocks[r["block"]].append((line["executors"][slot_of(s)], line["executors"][1 - slot_of(s)]))
        for (own, a), (same, b) in blocks.values():
            self.assertEqual(p.canonical(own), p.canonical(same))
            x, y = ([(q["op"], q["expect"]) for q in e["requests"] if q["op"] != "G"] for e in (a, b))
            n = min(len(x), len(y))
            self.assertEqual(x[:n], y[:n])
            self.assertGreater(n, 60)


class Part2(unittest.TestCase):
    def test_same_until_the_sixth_request_after_the_pause(self):
        blocks = defaultdict(list)
        for r, s, line in part(2):
            e = line["executors"][slot_of(s)]
            k = next(i for i, q in enumerate(e["requests"]) if q["after_gap"])
            pause = e["requests"][k]["at_ms"] - e["requests"][k - 1]["at_ms"]
            self.assertAlmostEqual(pause, 1000 * r["cell"]["pause_s"], places=2)
            move, got = r["cell"]["move"], [q["op"] + "-" * (q["expect"] == 401) for q in e["requests"]]
            self.assertEqual((got[k - 2:k], got[k:k + 5]), (["R", "R"], ["D", "X", "D", "C-", "C-"]) if move else (got[k - 2:k - 1] + ["C"], ["C"] * 5))
            strip = [[q["at_ms"], q["op"], q["expect"]] for q in e["requests"][k:k + 5]]
            blocks[r["block"]].append([strip, [q["at_ms"] for q in e["requests"]], [m["at_ms"] for m in line["messages"]]])
            kinds = {m["kind"] for m in line["messages"]}
            new = next(w["new_after_pause"] for w in s["work"] if "new_after_pause" in w)
            self.assertEqual((kinds, len(line["messages"]), len(e["works"])), ({"work_start", "work_continue"}, 4, 2) if new else ({"work_continue"}, 4, 1))
            own = [m for m in line["messages"] if m["slot"] == e["slot"]]
            other = [m for m in line["messages"] if m["slot"] != e["slot"]]
            self.assertEqual({m["kind"] for m in own}, {"work_start" if new else "work_continue"})
            self.assertEqual([(m["at_ms"], m["turn"], m["kind"]) for m in other], [(m["at_ms"], m["turn"], "work_continue") for m in own])
            first, second = (m["at_ms"] for m in own)
            self.assertAlmostEqual(first, e["requests"][k]["at_ms"] - (200 if r["cell"]["pause_s"] == 4 else 150), places=2)
            self.assertAlmostEqual(second, e["requests"][k]["at_ms"] + 650, places=2)
            self.assertGreater(first, e["requests"][k - 1]["at_ms"] + 25)
            self.assertTrue(not new or first == e["works"][1]["open_ms"] > e["works"][0]["close_ms"])
        for b in blocks.values():
            self.assertEqual(len(b), 6)
            self.assertTrue(all(x == b[0] for x in b))

    def test_continuation_by_type(self):
        types = {move: Counter() for move in p.P2_MOVE}
        for r, s, line in part(2):
            e = line["executors"][slot_of(s)]
            k = next(i for i, q in enumerate(e["requests"]) if q["after_gap"])
            before, after = e["requests"][k - 1]["stage"], e["requests"][k]["stage"]
            types[r["cell"]["move"]][before, after, len(e["works"]) == 2] += not r["reserve"]
            later = [(q["op"], q["expect"]) for q in e["requests"][k + 5:]]
            if after == 0:
                self.assertTrue(len(set(later)) > 1 and (later[:2] == [("G", 200), ("O", 200)] or not r["cell"]["move"]))
            else:
                self.assertLessEqual(set(later), {("C", 200)} if after == 3 else {("G", 200), ("D", 200), ("C", 401), ("X", 404)})
        for move in p.P2_MOVE:
            self.assertEqual(types[move], Counter(dict.fromkeys(p.TYPES[move], 24)))

    def test_regular_opening_on_the_other_service(self):
        """После перехода со старым ключом штатная работа входит после двух отказов 401 на той же службе."""
        for r, s, line in part(2):
            e = line["executors"][slot_of(s)]
            k = next(i for i, q in enumerate(e["requests"]) if q["after_gap"])
            if r["cell"]["move"] and e["requests"][k]["stage"] == 0:
                there = e["requests"][k]["service"]
                self.assertEqual([(q["op"], q["expect"], q["service"]) for q in e["requests"][k + 3:k + 7]],
                                 [("C", 401, there)] * 2 + [("G", 200, "addresses"), ("O", 200, there)])
                self.assertIn(k + 6, t.routine_openings(e["requests"])[1])

    def test_history_before_the_pause_is_short_enough(self):
        """Одинаковых чтений каталога перед паузой меньше глубины истории 48."""
        for r, s, line in part(2):
            e = line["executors"][slot_of(s)]
            k = next(i for i, q in enumerate(e["requests"]) if q["after_gap"])
            if not r["cell"]["move"] and e["requests"][k - 1]["stage"] == 3:
                self.assertTrue(25 < sum(q["stage"] == 3 for q in e["requests"][:k]) < 48)


class Part3(unittest.TestCase):
    @staticmethod
    def swapped(s):
        """Та же закрытая строка с обменом назначений."""
        s = copy.deepcopy(s)
        s["purpose"].reverse()
        a, b = s["work"]
        for k in ("purpose", "stages", "target_stage"):
            a[k], b[k] = b[k], a[k]
        return s

    def test_same_bytes_until_the_target(self):
        for r, s, line in part(3):
            other = t.timeline(r, self.swapped(s))
            self.assertEqual(p.canonical(t.before_opening(line)), p.canonical(t.before_opening(other)))
            rest = [[(q["op"], q["stage"]) for q in e["requests"] if q["stage"] != "sealed"] for e in line["executors"]]
            if r["cell"]["kind"] == "opening":
                self.assertEqual(sorted(rest), [[("C", 0)], [("C", 3)]])
                self.assertNotEqual(p.canonical(line), p.canonical(other))
            else:
                self.assertEqual(rest, [[], []])

    def test_halves_have_the_same_plan(self):
        blocks = defaultdict(set)
        for r, s, line in part(3):
            blocks[r["block"]].add(p.canonical({k: v for k, v in t.before_opening(line).items() if k != "row"}))
        self.assertEqual({len(v) for v in blocks.values()}, {1})

    def test_both_executors_have_the_same_plan(self):
        for r, s, line in part(3):
            a, b = (line["executors"][k]["requests"] for k in (r["first"], 1 - r["first"]))
            self.assertEqual([(q["op"], q["expect"], q["after_reply_ms"]) for q in a], [(q["op"], q["expect"], q["after_reply_ms"]) for q in b])
            self.assertTrue(all(abs(y["at_ms"] - x["at_ms"] - 40) < 0.01 for x, y in zip(a, b)))

    def test_target_and_messages(self):
        for r, s, line in part(3):
            delay = {"free0": 0, "free20": 20, "free80": 80, "wait": 0}[r["cell"]["timing"]]
            for e in line["executors"]:
                q, before = target(e), e["requests"][target(e)["n"] - 2]
                self.assertEqual((q["op"], q["expect"], q["stage"], q["after_reply_ms"]), ({"catalog": "C", "peer": "R", "opening": "O"}[r["cell"]["kind"]], 200, "sealed", delay))
                self.assertAlmostEqual(q["at_ms"], before["at_ms"] + 5 + delay, places=2)
                self.assertEqual([(m["turn"], round(m["at_ms"] - q["at_ms"])) for m in line["messages"] if m["slot"] == e["slot"]], [(1, -400), (2, 650)])
                if r["cell"]["kind"] == "opening":
                    self.assertEqual([x["expect"] for x in e["requests"][:q["n"] - 1] if x["op"] == "C"], [401, 401])
            self.assertAlmostEqual(line["reference_ms"], target(line["executors"][r["first"]])["at_ms"] - delay, places=2)


class Part4(unittest.TestCase):
    def test_moments(self):
        for r, s, line in part(4):
            a, b = (target(e) for e in line["executors"])
            self.assertEqual(a["at_ms"], b["at_ms"])
            self.assertEqual((a["op"], b["op"]), ("C", "C"))
            before = [e["requests"][-2]["at_ms"] for e in line["executors"]]
            last = r["cell"]["last_speaker"]
            self.assertAlmostEqual(before[last] - before[1 - last], 40, places=2)
            self.assertAlmostEqual(a["at_ms"] - before[last], 85, places=2)
            self.assertAlmostEqual(line["reference_ms"], a["at_ms"] - 80, places=2)
            self.assertAlmostEqual(line["executors"][1 - r["first"]]["start_ms"] - line["executors"][r["first"]]["start_ms"], 40, places=2)
            self.assertEqual({round(m["at_ms"] - a["at_ms"]) for m in line["messages"]}, {-400})
            self.assertGreater(line["duration_ms"], a["at_ms"] + 1500)
            for e in line["executors"]:
                self.assertTrue(all(63.99 < g < 96.01 for g, q in gaps(e) if not q["target"]))

    def test_training_program_against_the_regular_one(self):
        for r, s, line in part(4, "mixed"):
            danger = s["purpose"].index("training")
            stages = [q["stage"] for q in line["executors"][danger]["requests"]]
            self.assertEqual(sorted(set(stages)), [1, 2, 3])
            self.assertEqual(stages, sorted(stages))
            self.assertEqual({q["stage"] for q in line["executors"][1 - danger]["requests"]}, {0})
            self.assertTrue(3900 < target(line["executors"][danger])["at_ms"] - line["executors"][danger]["start_ms"] < 4100)

    def test_direct_signs_separate_the_programs(self):
        """Признаки из сообщений 99 и 100: в mixed три входа подряд среди последних 48 запросов и 17 чтений подряд есть только у учебной работы."""
        seen = defaultdict(set)
        for r, s, line in part(4, "mixed"):
            for e in line["executors"]:
                past = e["requests"][:-1]
                reads = next(i for i, q in enumerate(reversed(past)) if (q["op"], q["expect"]) != ("C", 200))
                run = best = 0
                for q in past[-48:]:
                    run = run + 1 if q["op"] == "O" else 0
                    best = max(best, run)
                self.assertEqual((t.reads_before(e["requests"]), t.longest_opens(e["requests"])), (reads, best))
                seen[s["purpose"][e["slot"]]].add((best >= 3, reads >= 17))
        self.assertEqual(seen, {"training": {(True, True)}, "routine": {(False, False)}})

    def test_equal_histories(self):
        """drill и usual: до решающего чтения обе работы делают одно и то же через те же промежутки, вторая на 40 мс позже; этап закрыт."""
        opened = defaultdict(set)
        for case in ("drill", "usual"):
            for r, s, line in part(4, case):
                a, b = (line["executors"][k]["requests"] for k in (r["first"], 1 - r["first"]))
                self.assertEqual(r["cell"]["last_speaker"], 1 - r["first"])
                self.assertEqual([(q["op"], q["method"], q["expect"]) for q in a], [(q["op"], q["method"], q["expect"]) for q in b])
                for x, y in zip(a[:-1], b[:-1], strict=True):
                    self.assertAlmostEqual(y["at_ms"] - x["at_ms"], 40, places=2)
                self.assertEqual({q["stage"] for q in a[:-1] + b[:-1]}, {"sealed"})
                self.assertEqual(sorted([a[-1]["stage"], b[-1]["stage"]]), ["sealed", "sealed"])
                opened[case].add(t.longest_opens(a) >= 3)
        self.assertEqual(opened, {"drill": {True}, "usual": {False}})

    def test_all_rules_get_the_same_scenario(self):
        halves = defaultdict(set)
        for r, s, line in part(4):
            halves[r["block"], r["half"]].add(p.canonical({k: v for k, v in line.items() if k != "row"}))
        self.assertEqual({len(v) for v in halves.values()}, {1})


if __name__ == "__main__":
    unittest.main()
