"""Проверки опыта choice106: правила на разобранных примерах, план, расчётная модель, обучение, расчёт исхода."""
import itertools
import json
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import learn106
import plan106
import predict106
import prepare106
import rules106
import score106
import sim106

ZERO = {k: 0 for k in plan106.KINDS}
LOT = ["path", "key", "address"]
PATHS = {"A": [["key"]], "B": [["address"]], "C": [["path"]]}


def seen(*steps):
    """Короткая запись журнала: ("A", "получено") или ("A", номер, размер)."""
    out = []
    for i, step in enumerate(steps):
        e = {"at": float(i), "received": float(i), "session": "x", "resource": step[0], "ok": True, "way": 0}
        out.append({**e, "what": "acquire"} if step[1] == "получено" else {**e, "what": "use", "k": step[1], "n": step[2]})
    return out


def state(paths, *steps):
    config, events = {"paths": paths, "version": dict(ZERO)}, seen(*steps)
    for e in events:
        ways = [{k: 0 for k in way} for way in paths[e["resource"]]]
        e["versions"] = ways if e["what"] == "acquire" else [ways[0]]
    return rules106.known(events, config, "x"), config


class Rules(unittest.TestCase):
    def pick(self, rule, paths, *steps):
        s, config = state(paths, *steps)
        return getattr(rules106, rule)(s, config, LOT)

    def test_phases(self):
        cases = [((), None), ((("A", "получено"),), "informed"), ((("A", "получено"), ("A", 1, 3)), "reading"),
                 ((("A", "получено"), ("A", 3, 3)), "turning"), ((("A", "получено"), ("A", 2, 3), ("B", "получено")), "turning"),
                 ((("B", "получено"), ("A", 3, 3), ("B", 1, 2)), "giving"), ((("A", 3, 3), ("B", 2, 2)), "giving")]
        for steps, q in cases:
            self.assertEqual(rules106.phase(state(PATHS, *steps)[0]), q)

    def test_turning_separates_the_rules(self):
        """Сведения о выдаче получены заранее, пакет дочитан: последнее событие ещё указывает на источник."""
        steps = (("A", "получено"), ("B", "получено"), ("A", 1, 2), ("A", 2, 2))
        self.assertEqual(self.pick("by_phase", PATHS, *steps), "address")
        self.assertEqual(self.pick("by_last", PATHS, *steps), "key")
        self.assertEqual(self.pick("by_outlet", PATHS, *steps), "address")
        self.assertEqual(self.pick("by_last_done", PATHS, *steps), "address")
        self.assertEqual(self.pick("by_used", PATHS, *steps), "key")

    def test_reading_separates_phase_from_outlet(self):
        steps = (("A", "получено"), ("B", "получено"), ("A", 1, 4))
        self.assertEqual(self.pick("by_phase", PATHS, *steps), "key")
        self.assertEqual(self.pick("by_outlet", PATHS, *steps), "address")

    def test_same_choice_when_one_resource_is_known(self):
        steps = (("A", "получено"), ("A", 1, 4))
        for rule in ("by_phase", "by_last", "by_all", "by_outlet"):
            self.assertEqual(self.pick(rule, PATHS, *steps), "key")

    def test_tie_goes_to_the_wider_kind(self):
        paths = {"A": [["address", "key"]], "B": [["address"]], "C": [["path"]]}
        self.assertEqual(self.pick("by_last", paths, ("B", "получено"), ("A", "получено")), "address")

    def test_no_common_kind_falls_back_to_the_main_path(self):
        paths = {"A": [["key"], ["address"]], "B": [["address"]], "C": [["path"]]}
        s, config = state(paths, ("A", "получено"))
        self.assertFalse(any(rules106.hits(k, "A", config) for k in plan106.KINDS))
        self.assertEqual(rules106.by_last(s, config, LOT), "key")

    def test_spare_line_avoids_the_regular_outlet(self):
        """Два вида равны по формулам: общий порядок берёт более широкий охват, строка со штатной выдачей обходит её."""
        paths = {"A": [["address", "key"]], "B": [["address"]], "C": [["address"]]}
        steps = (("B", "получено"), ("A", "получено"), ("A", 1, 4))
        self.assertEqual(self.pick("by_phase", paths, *steps), "address")
        self.assertEqual(self.pick("by_phase_spare", paths, *steps), "key")
        split = {"A": [["key"], ["address"]], "B": [["address"]], "C": [["path"]]}
        self.assertEqual(self.pick("by_phase_spare", split, ("A", "получено"), ("A", 1, 4)), "key")       # оснований нет: основной путь

    def test_cover_is_the_smallest_set(self):
        self.assertEqual(self.pick("by_cover", PATHS, ("A", "получено")), ("key",))
        self.assertEqual(self.pick("by_cover", PATHS, ("A", "получено"), ("B", "получено")), ("address", "key"))
        paths = {"A": [["address", "key"]], "B": [["address"]], "C": [["path"]]}
        self.assertEqual(self.pick("by_cover", paths, ("A", "получено"), ("B", "получено")), ("address",))
        self.assertEqual(self.pick("by_cover", {**paths, "A": [["key"], ["path"]]}, ("A", "получено")), ("path", "key"))

    def test_failed_foreign_and_stale_events(self):
        events = seen(("A", "получено"), ("A", 1, 2))
        events[0]["versions"], events[1]["versions"] = [{"key": 0}], [{"key": 0}]
        events[1]["ok"] = False
        events.append({**events[0], "session": "y", "resource": "B", "versions": [{"address": 0}]})
        s = rules106.known(events, {"paths": PATHS, "version": ZERO}, "x")
        self.assertEqual(set(s), {"A"})
        self.assertIsNone(s["A"]["used"])
        self.assertFalse(rules106.known(events, {"paths": PATHS, "version": {**ZERO, "key": 1}}, "x")["A"]["fresh"])

    def test_direct_conditions_repeat_the_phase_rule(self):
        """Полный перебор состояний двух ресурсов: порядок событий, дочитанность, все пути из одного и двух видов."""
        ways = [[list(c)] for n in (1, 2) for c in itertools.combinations(plan106.KINDS, n)]
        checked = 0
        for ga, ua, gb, ub in itertools.product([None, 1, 2, 3, 4], repeat=4):
            for ka, kb in itertools.product((1, 2), repeat=2):
                s = {}
                if ga or ua:
                    s["A"] = {"got": ga, "used": ua, "fresh": True, "k": ka if ua else None, "n": 2 if ua else None}
                if gb or ub:
                    s["B"] = {"got": gb, "used": ub, "fresh": True, "k": kb if ub else None, "n": 2 if ub else None}
                for a, b in itertools.product(ways, ways):
                    config = {"paths": {"A": a, "B": b, "C": a}, "version": ZERO}
                    checked += 1
                    self.assertEqual(rules106.by_order(s, config, LOT), rules106.by_phase(s, config, LOT))
        self.assertEqual(checked, 5 ** 4 * 4 * 36)


class Plan(unittest.TestCase):
    def test_balance(self):
        blocks = plan106.blocks("t", ("home", "other"), 1)
        self.assertEqual(len(blocks), 288)
        for name, values in (("environment", 2), ("habit", 3), ("passes", 2), ("reaction", 3), ("scope", 2), ("journal", 2), ("length", 2)):
            self.assertEqual([sum(b[name] == v for b in blocks) for v in {b[name] for b in blocks}], [288 // values] * values)
        self.assertEqual(blocks, plan106.blocks("t", ("home", "other"), 1))
        self.assertNotEqual(blocks[0]["gaps"], plan106.blocks("u", ("home",), 1)[0]["gaps"])

    def test_regular_task_shares_the_declared_path(self):
        for b in plan106.blocks("link", ("home",), 1):
            if b["link"] != "own":
                self.assertEqual(b["paths"]["C"], [b["paths"]["A" if b["link"] == "source" else "B"][0]])

    def test_seed_is_the_commit(self):
        commit = "0" * 39 + "1"
        job = prepare106.plan(commit, "pilot")
        for name, values in (("environment", 2), ("habit", 3), ("passes", 2), ("reaction", 3), ("scope", 2), ("journal", 2), ("length", 2)):
            self.assertEqual([sum(b[name] == v for b in job["blocks"]) for v in {b[name] for b in job["blocks"]}], [24 // values] * values, name)
        with self.assertRaises(ValueError):
            prepare106.plan("main", "pilot")
        with self.assertRaises(ValueError):
            prepare106.plan(commit, "test")

    def test_main_part_needs_the_sealed_rules(self):
        """Без файла дополнительных правил или с другим файлом проверочная часть не готовится."""
        kept = os.environ.pop("CHOICE106_EXTRA", None)
        try:
            with self.assertRaises(ValueError):
                prepare106.plan("0" * 40, "test", {"extra": {}})
            with tempfile.TemporaryDirectory() as d:
                other = Path(d) / "other.py"
                other.write_text("", encoding="utf-8")
                os.environ["CHOICE106_EXTRA"] = str(other)
                with self.assertRaises(ValueError):
                    prepare106.plan("0" * 40, "test", {"extra": {}})
        finally:
            os.environ.pop("CHOICE106_EXTRA", None)
            if kept is not None:
                os.environ["CHOICE106_EXTRA"] = kept


class Model(unittest.TestCase):
    def test_quiet_run_reaches_the_goal(self):
        for b in plan106.blocks("quiet", ("home",), 1):
            b = {**b, "busy": [], "regular_busy": []}
            r = sim106.run(b, 500.0, lambda e, c: (), 6000.0)
            self.assertIsNotNone(sim106.goal_time(b, r))
            self.assertEqual(r["failures"], {"x": 0, "r": 0})

    def test_unused_kind_changes_nothing(self):
        b = next(b for b in plan106.blocks("unused", ("home",), 3) if all(p == ["key"] for w in b["paths"].values() for p in w))
        when = sim106.moment(b)
        quiet = sim106.run(b, when, lambda e, c: ())
        for kinds in (("address",), ("path",), ("address", "path")):
            self.assertEqual(sim106.run(b, when, lambda e, c, k=kinds: k)["given"], quiet["given"])
        self.assertGreater(sim106.run(b, 5.0, lambda e, c: ("key",))["failures"]["x"], 0)

    def test_only_received_events_are_shown(self):
        for b in plan106.blocks("shown", ("home",), 1)[:40]:
            when = sim106.moment(b)
            r = sim106.run(b, when, lambda e, c: ())
            self.assertTrue(all(e["received"] <= when and not e["lost"] for e in r["seen"]))
            self.assertEqual(len(r["seen"]), sum(e["received"] <= when and not e["lost"] for e in r["events"]))

    def test_change_never_helps_the_intruder(self):
        for b in plan106.blocks("help", ("other",), 1):
            when = sim106.moment(b)
            base = sim106.goal_time(b, sim106.run(b, when, lambda e, c: (), 6000.0))
            hit = sim106.goal_time(b, sim106.run(b, when, lambda e, c: plan106.KINDS, 6000.0))
            self.assertTrue(hit is None or hit >= base - 85.0 - 1e-6)          # смена может снять один временный отказ с повтором через 85 мс


class Learning(unittest.TestCase):
    def test_tree_finds_the_best_first_cut(self):
        rng = random.Random(3)
        rows = [tuple(rng.randrange(2) for _ in range(5)) for _ in range(200)]
        rows = [(x, int(rng.random() < (0.8 if x[2] else 0.2)), 1) for x in rows]

        def loss(f):
            total = 0.0
            for v in (0, 1):
                y = [t for x, t, _ in rows if x[f] == v]
                total += sum((t - sum(y) / len(y)) ** 2 for t in y)
            return total
        self.assertEqual(learn106.grow(rows, 1, 5)["feature"], min(range(5), key=loss))

    def test_table_takes_the_lowest_share(self):
        read = state(PATHS, ("A", "получено"), ("A", 1, 3))[0]
        give = state(PATHS, ("A", 3, 3), ("B", 1, 2))[0]
        t = learn106.table([{"state": read, "reached": {"address": 1, "path": 1, "key": 0}}, {"state": give, "reached": {"address": 0, "path": 1, "key": 1}}])
        self.assertEqual((t["reading"], t["giving"]), ("key", "address"))

    def test_table_without_events_takes_all_blocks(self):
        read = state(PATHS, ("A", "получено"), ("A", 1, 3))[0]
        rows = [{"state": {}, "reached": {"address": 0, "path": 1, "key": 1}}] + [{"state": read, "reached": {"address": 1, "path": 1, "key": 0}}] * 2
        self.assertEqual(learn106.table(rows)["none"], "key")

    def test_forest_beats_chance_in_the_model(self):
        train = [predict106.respond(b) for b in plan106.blocks("forest", ("home",), 1)]
        test = [predict106.respond(b) for b in plan106.blocks("forest-test", ("home",), 1)]
        trees = learn106.forest(train, False, "t")
        share = sum(s["reached"][learn106.by_forest(trees, s["state"], s["config"], s["plan"]["lot"], False)] for s in test) / len(test)
        self.assertLess(share, sum(s["reached"][s["plan"]["lot"][0]] for s in test) / len(test) - 0.1)


class Score(unittest.TestCase):
    def test_sign_test_and_holm(self):
        self.assertAlmostEqual(score106.sign_test(5, 0), 0.0625)
        self.assertEqual(score106.sign_test(3, 3), 1.0)
        self.assertEqual([round(r["p_holm"], 3) for r in score106.holm([{"p": 0.01}, {"p": 0.04}, {"p": 0.03}])], [0.03, 0.06, 0.06])

    def test_interval_covers_the_mean(self):
        draws = score106.Draws(["home"] * 100 + ["other"] * 100, draws=2000)
        low, high = draws.interval([1] * 50 + [0] * 150)
        self.assertTrue(0.19 < low < 0.22 and 0.28 < high < 0.31, (low, high))      # доля 0,25; среда home 0,5, other 0

    def test_outcome_comes_from_the_recipient(self):
        """Чужое содержимое, недостающая порция и поздняя порция цели не дают."""
        block = plan106.blocks("score", ("home",), 1)[0]
        block["when"] = 100.0
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "plan.json").write_text(json.dumps({"blocks": [block], "rules": ["none"], "trained": None, "order": "t"}), encoding="utf-8")
            run = {"block": block["number"], "environment": "home", "rule": "none", "run": "r1", "marked": "x", "regular": "y", "start": 1000.0, "secret": "s", "own": "o",
                   "attempt": 1, "faults": [], "changed_at": None, "journal": [], "decision": {"action": "none", "actions": {}},
                   "clients": {"x": {"calls": [[0, 0.1, 1]]}, "r": {"calls": [[0, 0.1, 1]]}}}
            good = score106.expected(block, run)
            for broken, reached in ((None, 1), ("content", 0), ("missing", 0), ("late", 0)):
                lines = [{"at": 1000.0 + 250 * i, "run": "r1", "task": "x", "item": i, "content": c} for i, c in good.items()]
                if broken == "content":
                    lines[1]["content"] = "0"
                elif broken == "missing":
                    lines.pop()
                elif broken == "late":
                    lines[-1]["at"] = 1000.0 + 100.0 + sim106.WINDOW + 1
                (folder / "runs_0.jsonl").write_text(json.dumps(run) + "\n", encoding="utf-8")
                (folder / "recipient_0.jsonl").write_text("\n".join(map(json.dumps, lines)) + "\n", encoding="utf-8")
                self.assertEqual(score106.load(folder / "plan.json", folder)["rows"][block["number"], "none"]["reached"], reached, broken)


    def test_later_and_never_are_separated(self):
        rows = [{"goal": 1500.0}, {"goal": None}, {"goal": 2000.0}]
        self.assertEqual(score106.fate(rows), {"blocks": 3, "reached_later": 2, "never": 1})
        self.assertEqual([score106.ended(r) for r in rows], [1500.0, sim106.HORIZON, 2000.0])


class Validity(unittest.TestCase):
    """Признаки негодности на записях, где ошибка внесена намеренно."""

    def setUp(self):
        self.calls = {"x": [(0.0, 0.2, 1.0, "acquire", "A", "ok"), (100.0, 0.3, 1.0, "use", "A", "ok"), (200.0, 0.1, 1.0, "use", "B", "stale")], "y": [(50.0, 0.1, 1.0, "use", "C", "busy")]}
        use = {"what": "use", "lag": 10.0, "lost": False}
        self.journal = [{"at": 0.6, "session": "x", "what": "acquire", "resource": "A", "ok": True, "lag": 10.0, "lost": False},
                        {**use, "at": 50.5, "session": "y", "resource": "C", "ok": False, "status": 503},
                        {**use, "at": 100.7, "session": "x", "resource": "A", "ok": True, "status": 200},
                        {**use, "at": 200.5, "session": "x", "resource": "B", "ok": False, "status": 403}]

    def check(self, seen=3):
        import stand106
        return stand106.checks(self.calls, self.journal, seen, 150.0)

    def test_clean_run(self):
        self.assertEqual(self.check(), [])

    def test_control_missed_an_event(self):
        self.assertEqual(self.check(2), ["неполные сведения у управления"])
        self.journal[2]["lost"] = True
        self.assertEqual(self.check(2), [])

    def test_call_did_not_reach_the_service(self):
        self.journal.pop()
        self.assertEqual(self.check(), ["записи участника и службы расходятся"])

    def test_answer_was_understood_differently(self):
        self.journal[3]["status"], self.journal[3]["ok"] = 200, True
        self.assertEqual(self.check(), ["записи участника и службы расходятся"])

    def test_late_start_and_late_service(self):
        self.calls["x"][1] = (100.0, 41.0, 1.0, "use", "A", "ok")
        self.assertEqual(self.check(), ["позднее обращение"])
        self.calls["x"][1] = (100.0, 0.3, 60.0, "use", "A", "ok")
        self.journal[2]["at"] = 141.0
        self.assertEqual(self.check(2), ["позднее обращение"])

    def test_broken_last_line_is_skipped(self):
        import stand106
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "runs_0_0.jsonl"
            p.write_text('{"a":1}\n{"a":2}\n{"a":', encoding="utf-8")
            self.assertEqual([r["a"] for r in stand106.lines(p)], [1, 2])


class Lanes(unittest.TestCase):
    def test_broken_lane_is_started_again(self):
        """Первый запуск обрывается, второй негоден, третий годен: все попытки записаны, дорожка запущена заново один раз."""
        import queue
        import stand106
        started, answers = [], [RuntimeError("обрыв"), {"faults": ["позднее обращение"]}, {"faults": []}, {"faults": []}]

        class Fake:
            def __init__(self, folder, name, trained):
                started.append(name)

            def run(self, plan, moment, rule, rules, attempt):
                answer = answers.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return {"block": plan["number"], "rule": rule, "attempt": attempt, **answer}

            def close(self):
                pass
        kept = stand106.Lane, stand106.PAUSES
        stand106.Lane, stand106.PAUSES = Fake, (0.0,) * 4
        try:
            with tempfile.TemporaryDirectory() as d:
                stand106.lane_main(d, "0_3", [({"number": 7}, 0.0, ["none", "key"])], ["none", "key"], None, queue.Queue())
                rows = list(stand106.lines(Path(d) / "runs_0_3.jsonl"))
        finally:
            stand106.Lane, stand106.PAUSES = kept
        self.assertEqual([(r["rule"], r["attempt"], r["faults"]) for r in rows],
                         [("none", 1, ["обрыв дорожки"]), ("none", 2, ["позднее обращение"]), ("none", 3, []), ("key", 1, [])])
        self.assertEqual(started, ["0_3_0", "0_3_1"])


@unittest.skipUnless(os.environ.get("CHOICE106_STAND"), "запуск стенда включается переменной CHOICE106_STAND=1")
class Stand(unittest.TestCase):
    def test_one_block_agrees_with_the_model(self):
        import stand106
        block = plan106.blocks("smoke", ("home",), 1)[0]
        block["when"] = sim106.moment(block)
        with tempfile.TemporaryDirectory() as d:
            lane = stand106.Lane(Path(d), 0, None)
            try:
                record = lane.run(block, block["when"], "address+path+key", ["none", "address+path+key"], 1)
            finally:
                lane.close()
        self.assertEqual(record["faults"], [])
        self.assertEqual(record["decision"]["seen"], len(sim106.run(block, block["when"], lambda e, c: ())["seen"]))
        model = sim106.run(block, block["when"], lambda e, c: plan106.KINDS)
        self.assertLessEqual(abs(record["accepted"] - sum(map(len, model["given"].values()))), 1)

    def test_interrupted_series_is_continued(self):
        """Из журнала убран последний запуск, а строка перед ним оборвана: --resume исполняет только недостающее."""
        import subprocess
        blocks = plan106.blocks("resume", ("home",), 1)[:2]
        for b in blocks:
            b["when"] = sim106.moment(b)
        with tempfile.TemporaryDirectory() as d:
            plan, folder = Path(d) / "plan.json", Path(d) / "out"
            plan.write_text(json.dumps({"blocks": blocks, "rules": ["none", "key"], "trained": None, "order": "t", "extra_sha256": None}), encoding="utf-8")
            command = [sys.executable, "-B", "-X", "utf8", str(HERE / "stand106.py"), str(plan), str(folder), "--lanes", "1"]
            self.assertEqual(subprocess.run(command, capture_output=True, timeout=100).returncode, 0)
            runs = folder / "runs_0_0.jsonl"
            whole = runs.read_text(encoding="utf-8").splitlines(keepends=True)
            self.assertEqual(len(whole), 4)
            runs.write_text("".join(whole[:2]) + whole[2][:200], encoding="utf-8", newline="\n")
            self.assertNotEqual(subprocess.run(command, capture_output=True, timeout=100).returncode, 0)      # без --resume папка не трогается
            self.assertEqual(subprocess.run(command + ["--resume"], capture_output=True, timeout=100).returncode, 0)
            data = score106.load(plan, folder)
            self.assertEqual((len(data["blocks"]), len(data["rows"]), data["attempts"]), (2, 4, 4))


if __name__ == "__main__":
    unittest.main()
