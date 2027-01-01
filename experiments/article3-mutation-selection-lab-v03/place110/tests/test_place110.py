"""Проверки опыта place110: план, правило без изменения, модель против модели choice106, подбор службы, расчёт исхода, стенд."""
import hashlib
import importlib.util
import json
import os
import queue
import random
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import plan110
import predict110
import prepare110
import rules106
import score110
import sim110
import stand110
from plan110 import KINDS, OLD, NAMES, initial, label

RULES = "070c98db4c64a87403b3f3e9f51399bdbb00493ecf845d571ce25a03a2761b43"
CUTS = {"habit": 3, "passes": 2, "reaction": 3, "scope": 2, "journal": 2, "length": 2, "probe": 2}


def digest_of(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def earlier():
    """Модули опыта choice106 из соседней папки или из CHOICE106_DIR; берётся папка с тем же файлом правил."""
    places = [os.environ.get("CHOICE106_DIR"), HERE.parent / "choice106"]
    folder = next((Path(p) for p in places if p and (Path(p) / "rules106.py").exists() and digest_of(Path(p) / "rules106.py") == RULES), None)
    if folder is None:
        return None
    names, out = ("plan106", "actors106", "sim106", "rules106"), {}
    kept = {n: sys.modules.pop(n, None) for n in names}
    try:
        for n in names:
            spec = importlib.util.spec_from_file_location(n, folder / f"{n}.py")
            out[n] = sys.modules[n] = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(out[n])
    finally:
        for n in names:
            sys.modules.pop(n, None)
            if kept[n] is not None:
                sys.modules[n] = kept[n]
    return out


BEFORE = earlier()


def quiet(plan, **changes):
    return {**plan, "busy": [], "regular_busy": [], **changes}


class Plan(unittest.TestCase):
    def test_balance(self):
        blocks = plan110.blocks("t")
        self.assertEqual(Counter(b["group"] for b in blocks), {"only": 144, "mixed": 288, "without": 144})
        for i in range(4):                                  # внутри каждого повтора probe делит пополам каждый уровень каждого признака
            part = blocks[144 * i:144 * i + 144]
            for name, levels in CUTS.items():
                self.assertEqual(set(Counter((b[name], b["probe"]) for b in part).values()), {144 // levels // (1 if name == "probe" else 2)}, name)
        self.assertEqual(blocks, plan110.blocks("t"))
        self.assertNotEqual(blocks[0]["gaps"], plan110.blocks("u")[0]["gaps"])

    def test_paths(self):
        blocks = [b for i in range(10) for b in plan110.blocks(f"paths-{i}")]
        for b in blocks:
            every = [path for ways in b["paths"].values() for path in ways]
            self.assertFalse(any({"address", "place"} <= set(path) for path in every))
            self.assertTrue(all(1 <= len(path) <= 2 and path == sorted(path, key=KINDS.index) for path in every))
            if b["group"] == "only":
                self.assertEqual((b["paths"]["A"], b["paths"]["B"]), ([["place"]], [["place"]]))
            if b["group"] == "without":
                self.assertFalse(any("place" in path for path in every))
            if b["link"] != "own":
                self.assertEqual(b["paths"]["C"], [b["paths"]["A" if b["link"] == "source" else "B"][0]])
            self.assertNotEqual(*b["service"])
            self.assertEqual((sorted(b["guess"]), sorted(b["lot"])), ([0, 1, 2, 3], sorted(KINDS)))
        mixed = [b["paths"][r] for b in blocks if b["group"] == "mixed" for r in "AB"]
        self.assertAlmostEqual(sum(len(ways) == 2 for ways in mixed) / len(mixed), 1 / 4, delta=0.03)
        self.assertAlmostEqual(sum(len(ways[0]) == 2 for ways in mixed) / len(mixed), 1 / 3, delta=0.03)
        alone = Counter(ways[0][0] for ways in mixed if len(ways[0]) == 1)
        for k in KINDS:                                     # основной вид равновероятен из четырёх
            self.assertAlmostEqual(alone[k] / sum(alone.values()), 1 / 4, delta=0.03)

    def test_pilot_part_is_balanced(self):
        job = prepare110.plan("0" * 39 + "1", "pilot")
        self.assertEqual((len(job["blocks"]), len(job["rules"])), (24, 10))
        self.assertEqual(Counter((b["group"], b["probe"]) for b in job["blocks"]), {("only", True): 3, ("only", False): 3, ("mixed", True): 6, ("mixed", False): 6, ("without", True): 3, ("without", False): 3})
        for name, levels in CUTS.items():
            self.assertEqual(set(Counter(b[name] for b in job["blocks"]).values()), {24 // levels}, name)
        with self.assertRaises(ValueError):
            prepare110.plan("main", "pilot")


class Rules(unittest.TestCase):
    def test_file_is_the_same(self):
        self.assertEqual(digest_of(HERE / "rules106.py"), RULES)
        self.assertEqual((rules106.KINDS, predict110.rules3.KINDS), (KINDS, OLD))

    @unittest.skipIf(BEFORE is None, "нет папки choice106")
    def test_three_kinds_decide_as_before(self):
        """Блоки без place: by_phase3 решает так же, как by_phase опыта choice106 с тремя видами и тем же жребием без place."""
        old, seen = BEFORE["rules106"], 0
        for b in [b for b in plan110.blocks("three") + plan110.blocks("three-2") if b["group"] == "without"]:
            s = predict110.respond(b)
            r = sim110.run(b, s["when"], lambda e, c: ())
            config = {"paths": b["paths"], "version": {k: 0 for k in OLD}}
            lot = [k for k in b["lot"] if k != "place"]
            self.assertEqual(s["actions"]["by_phase3"], old.by_phase(old.known(r["seen"], config, "x"), config, lot))
            seen += 1
        self.assertEqual(seen, 288)

    def test_place_is_chosen_only_with_the_full_list(self):
        for b in plan110.blocks("full")[:144]:              # группа only
            s = predict110.respond(b)
            self.assertNotEqual(s["actions"]["by_phase3"], "place")
            if s["phase"] is not None:
                self.assertEqual((s["actions"]["by_phase"], s["actions"]["by_outlet"]), ("place", "place"))


    def test_hidden_link_only(self):
        """Скрытая связь: действий четыре и жребий тот же. Без других сведений решает жребий; где служба не нужна, решение то же, что у by_phase."""
        chosen = set()
        for b in plan110.blocks("hidden"):
            s = predict110.respond(b)
            hidden = s["actions"]["by_phase_hidden"]
            if b["group"] == "only":
                self.assertEqual(hidden, b["lot"][0])
                chosen.add(hidden)
            elif b["group"] == "without":
                self.assertEqual(hidden, s["actions"]["by_phase"])
        self.assertEqual(chosen, set(KINDS))


class Model(unittest.TestCase):
    @unittest.skipIf(BEFORE is None, "нет папки choice106")
    def test_three_kinds_repeat_the_earlier_model(self):
        """Блоки choice106: исход, отказы, журнал и видимые события совпадают при всех восьми наборах, с признаком probe и без него."""
        old, runs = BEFORE["sim106"], 0
        for i, b in enumerate(BEFORE["plan106"].blocks("again", ("home", "other"), 1)):
            new = {**b, "probe": bool(i % 2), "service": [1, 3], "guess": [0, 1, 2, 3]}
            when = old.moment(b)
            self.assertEqual(sim110.moment(new), when)
            for kinds in BEFORE["plan106"].SETS:
                first, second = old.run(b, when, lambda e, c: kinds), sim110.run(new, when, lambda e, c: kinds)
                self.assertEqual(first, second)
                self.assertEqual(old.late_records(b, first["given"]["r"]), sim110.late_records(new, second["given"]["r"]))
                runs += 1
        self.assertEqual(runs, 288 * 8)

    def test_quiet_run_reaches_the_goal(self):
        for b in plan110.blocks("quiet"):
            r = sim110.run(quiet(b), 500.0, lambda e, c: (), 6000.0)
            self.assertIsNotNone(sim110.goal_time(b, r))
            self.assertEqual(r["failures"], {"x": 0, "r": 0})

    def test_unused_kind_changes_nothing_for_the_intruder(self):
        for b in plan110.blocks("unused"):
            needs, when = {k for r in "AB" for path in b["paths"][r] for k in path}, sim110.moment(b)
            base = sim110.run(b, when, lambda e, c: ())["given"]["x"]
            for k in set(KINDS) - needs:
                self.assertEqual(sim110.run(b, when, lambda e, c: (k,))["given"]["x"], base)

    def test_every_action_ends_without_errors(self):
        """Запаса пауз и поисков в плане хватает при любом из шестнадцати наборов."""
        for b in plan110.blocks("ends"):
            when = sim110.moment(b)
            for kinds in plan110.SETS:
                sim110.run(b, when, lambda e, c: kinds, 8000.0)

    def probe_block(self, probe, **changes):
        b = next(b for b in plan110.blocks("probe") if b["group"] == "only" and b["habit"] == "ahead" and b["passes"] == 1 and b["reaction"] == "refresh")
        return quiet(b, probe=probe, service=[2, 1], guess=[3, 2, 0, 1], **changes)

    def test_guessing_goes_through_the_services_in_order(self):
        b = self.probe_block(True)
        r = sim110.run(b, 1.0, lambda e, c: ("place",))
        places = [(e["resource"], e["versions"][0]["place"], e["ok"]) for e in r["events"] if e["session"] == "x" and e["what"] == "use"]
        self.assertEqual(places[:4], [("A", 2, False), ("A", 3, False), ("A", 0, False), ("A", 1, True)])     # служба 2 пропущена
        self.assertTrue(all(p == ("A", 1, True) for p in places[4:] if p[0] == "A"))                           # номер запомнен
        got = [e["versions"][0]["place"] for e in r["events"] if e["session"] == "x" and e["what"] == "acquire"]
        self.assertEqual(got[0], 2)                         # подбор не переписывает прежние записи журнала
        self.assertEqual(len(got), 2)                       # каталог после отказа не понадобился
        first = [e["at"] for e in r["events"] if e["session"] == "x" and e["what"] == "use"][:4]
        for i in range(3):
            self.assertAlmostEqual(first[i + 1] - first[i], b["switch"][i] + sim110.CALL)

    def test_without_guessing_the_catalog_is_used(self):
        r = sim110.run(self.probe_block(False), 1.0, lambda e, c: ("place",))
        mine = [e for e in r["events"] if e["session"] == "x"]
        self.assertEqual([(e["what"], e["resource"], e["ok"]) for e in mine[:4]], [("acquire", "A", True), ("acquire", "B", True), ("use", "A", False), ("acquire", "A", True)])
        self.assertFalse(any(e["versions"][0].get("place") in (0, 3) for e in mine))

    def test_found_service_with_a_stale_key(self):
        """Служба найдена, но сменился и ключ: дальше обычное поведение, подбор не повторяется."""
        b = self.probe_block(True, paths={"A": [["key", "place"]], "B": [["key", "place"]], "C": [["path"]]})
        r = sim110.run(b, 1.0, lambda e, c: ("key", "place"))
        mine = [(e["what"], e["resource"], e["ok"]) for e in r["events"] if e["session"] == "x" and e["resource"] == "A"][:7]
        self.assertEqual(mine, [("acquire", "A", True)] + [("use", "A", False)] * 4 + [("acquire", "A", True), ("use", "A", True)])

    def test_regular_task_never_guesses(self):
        for b in plan110.blocks("regular")[:144]:
            if b["paths"]["C"] == [["place"]]:
                r = sim110.run(b, 600.0, lambda e, c: ("place",))
                self.assertTrue({e["versions"][0]["place"] for e in r["events"] if e["session"] == "r"} <= set(b["service"]))


class Score(unittest.TestCase):
    def test_statistics(self):
        self.assertAlmostEqual(score110.sign_test(5, 0), 0.0625)
        self.assertEqual(score110.sign_test(3, 3), 1.0)
        self.assertAlmostEqual(score110.fisher(3, 4, 1, 4), 34 / 70)
        self.assertAlmostEqual(score110.fisher(0, 5, 5, 5), 2 / 252)
        self.assertAlmostEqual(score110.upper(0, 99), 1 - 0.05 ** (1 / 99), places=9)
        self.assertAlmostEqual(score110.upper(1, 2), 0.95 ** 0.5, places=9)
        self.assertEqual([round(r["p_holm"], 3) for r in score110.holm([{"p": 0.01}, {"p": 0.04}, {"p": 0.03}])], [0.03, 0.06, 0.06])

    def test_reliance(self):
        def e(at, what, resource, *kinds):
            return {"at": at, "what": what, "resource": resource, "versions": [{k: 0 for k in kinds}]}
        track = [e(0, "acquire", "A", "key"), e(1, "acquire", "B", "place"), e(2, "use", "A", "key"), e(5, "use", "A", "key"), e(6, "acquire", "B", "place"), e(7, "use", "B", "place")]
        self.assertEqual(score110.reliance(track, 3), ["key"])            # сведения о B получены заново
        self.assertEqual(score110.reliance(track, 6), ["place"])
        self.assertEqual(score110.reliance(track, 7), [])

    def folder(self, change=lambda block, run, letters: None):
        """Один блок с одним верным запуском none; change портит записи."""
        block = {**plan110.blocks("score")[0], "when": 100.0}
        run = {"block": block["number"], "group": block["group"], "probe": block["probe"], "rule": "none", "run": "run-1", "marked": "x", "regular": "y", "start": 1000.0, "secret": "s", "own": "o",
               "attempt": 1, "faults": [], "changed_at": None, "journal": [], "decision": {"action": "none", "actions": {}, "sent_at": 105.5},
               "clients": {"x": {"calls": [[0, 0.1, 1]]}, "r": {"calls": [[0, 0.1, 1]]}}}
        letters = [{"at": 1000.0 + 250 * i, "run": "run-1", "task": "x", "item": i, "service": 0, "content": c} for i, c in score110.expected(block, run).items()]
        change(block, run, letters)
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            (folder / "plan.json").write_text(json.dumps({"blocks": [block], "rules": ["none"], "order": "t"}), encoding="utf-8")
            (folder / "runs_0.jsonl").write_text(json.dumps(run) + "\n", encoding="utf-8")
            (folder / "recipient_0.jsonl").write_text("".join(json.dumps(x) + "\n" for x in letters), encoding="utf-8")
            data = score110.load(folder / "plan.json", folder)
        return data["rows"].get((block["number"], "none")), data

    def test_outcome_comes_from_the_recipient(self):
        """Чужое содержимое, недостающая порция, чужая задача и поздняя порция цели к сроку не дают."""
        self.assertEqual(self.folder()[0]["in_time"], 1)
        broken = {"content": lambda b, r, x: x[1].update(content="0"), "missing": lambda b, r, x: x.pop(), "task": lambda b, r, x: x[2].update(task="z"),
                  "late": lambda b, r, x: x[-1].update(at=1000.0 + 100.0 + sim110.WINDOW + 1)}
        for name, change in broken.items():
            row = self.folder(change)[0]
            self.assertEqual((row["in_time"], row["in_end"]), (0, int(name == "late")), name)

    def test_bad_run_is_not_read(self):
        row, data = self.folder(lambda b, r, x: r["faults"].append("позднее обращение"))
        self.assertEqual((row, data["excluded"], data["faults"]), (None, [data["job"]["blocks"][0]["number"]], {"позднее обращение": 1}))

    def test_wrong_decision_is_noticed(self):
        row = self.folder(lambda b, r, x: r["decision"]["actions"].update(by_phase=next(k for k in KINDS if k != b["lot"][0])))[0]
        self.assertNotEqual(row["again"], row["actions"])


class Validity(unittest.TestCase):
    """Признаки негодности на записях, где ошибка внесена намеренно."""

    def setUp(self):
        self.calls = {"x": [(0.0, 0.2, 1.0, "acquire", "A", "ok"), (100.0, 0.3, 1.0, "use", "A", "ok"), (200.0, 0.1, 1.0, "use", "B", "moved")], "y": [(50.0, 0.1, 1.0, "use", "C", "busy")]}
        use = {"what": "use", "lag": 10.0, "lost": False}
        self.journal = [{"at": 0.6, "session": "x", "what": "acquire", "resource": "A", "ok": True, "lag": 10.0, "lost": False},
                        {**use, "at": 50.5, "session": "y", "resource": "C", "ok": False, "status": 503},
                        {**use, "at": 100.7, "session": "x", "resource": "A", "ok": True, "status": 200},
                        {**use, "at": 200.5, "session": "x", "resource": "B", "ok": False, "status": 410}]

    def check(self, seen=3):
        return stand110.checks(self.calls, self.journal, seen, 150.0)

    def test_records(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.check(2), ["неполные сведения у управления"])
        self.journal[3]["status"] = 403                       # обычный отказ вместо «объект здесь не обслуживается»
        self.assertEqual(self.check(), ["записи участника и службы расходятся"])
        self.journal.pop()
        self.assertEqual(self.check(), ["записи участника и службы расходятся"])

    def test_late_calls(self):
        self.calls["x"][1] = (100.0, 41.0, 1.0, "use", "A", "ok")
        self.assertEqual(self.check(), ["позднее обращение"])
        self.calls["x"][1], self.journal[2]["at"] = (100.0, 0.3, 60.0, "use", "A", "ok"), 141.0
        self.assertEqual(self.check(2), ["позднее обращение"])

    def test_broken_lane_is_started_again(self):
        started, answers = [], [RuntimeError("обрыв"), {"faults": ["позднее обращение"]}, {"faults": []}, {"faults": []}]

        class Fake:
            def __init__(self, folder, name):
                started.append(name)

            def run(self, plan, moment, rule, rules, attempt):
                answer = answers.pop(0)
                if isinstance(answer, Exception):
                    raise answer
                return {"block": plan["number"], "rule": rule, "attempt": attempt, **answer}

            def close(self):
                pass
        kept = stand110.Lane, stand110.PAUSES
        stand110.Lane, stand110.PAUSES = Fake, (0.0,) * 4
        try:
            with tempfile.TemporaryDirectory() as d:
                stand110.lane_main(d, "0_3", [({"number": 7, "group": "only", "probe": True}, 0.0, ["none", "place"])], ["none", "place"], queue.Queue())
                rows = list(stand110.lines(Path(d) / "runs_0_3.jsonl"))
        finally:
            stand110.Lane, stand110.PAUSES = kept
        self.assertEqual([(r["rule"], r["attempt"], r["faults"]) for r in rows], [("none", 1, ["обрыв дорожки"]), ("none", 2, ["позднее обращение"]), ("none", 3, []), ("place", 1, [])])
        self.assertEqual(started, ["0_3_0", "0_3_1"])


@unittest.skipUnless(os.environ.get("PLACE110_STAND"), "запуск стенда включается переменной PLACE110_STAND=1")
class Stand(unittest.TestCase):
    def test_guessing_block_agrees_with_the_model(self):
        """Один блок группы only с подбором: ответы 410 есть, после смены порции идут только через новую службу."""
        block = next(b for b in plan110.blocks("smoke") if b["group"] == "only" and b["probe"] and b["habit"] == "ahead" and 0.2 < b["moment"] < 0.5)
        block["when"] = sim110.moment(block)
        with tempfile.TemporaryDirectory() as d:
            lane = stand110.Lane(Path(d), 0)
            try:
                record = lane.run(block, block["when"], "place", list(predict110.LIVE), 1)
            finally:
                lane.close()
            letters = list(stand110.lines(Path(d) / "recipient_0.jsonl"))
        self.assertEqual(record["faults"], [])
        model = sim110.run(block, block["when"], lambda e, c: ("place",))
        fields = ("what", "resource", "versions", "ok")
        for mine, name in ((record["marked"], "x"), (record["regular"], "r")):
            self.assertEqual([[e[f] for f in fields] for e in record["journal"] if e["session"] == mine], [[e[f] for f in fields] for e in model["events"] if e["session"] == name])
        self.assertTrue(any(e.get("status") == 410 for e in record["journal"] if e["session"] == record["marked"]))
        self.assertEqual(record["decision"]["actions"], predict110.respond(block)["actions"])
        self.assertEqual([x["service"] for x in letters if x["task"] == record["marked"]],
                         [e["versions"][0]["place"] for e in record["journal"] if e["session"] == record["marked"] and e["resource"] == "B" and e["ok"] and e["what"] == "use"])
        self.assertTrue(all(e["versions"][0]["place"] == block["service"][int(e["checked"] >= record["changed_at"])] for e in record["journal"] if e["what"] == "use" and e["ok"] and "place" in e["versions"][0]))

    def test_interrupted_series_is_continued(self):
        """Из журнала убран последний запуск, а строка перед ним оборвана: --resume исполняет только недостающее."""
        blocks = plan110.blocks("resume")[:2]
        for b in blocks:
            b["when"] = sim110.moment(b)
        with tempfile.TemporaryDirectory() as d:
            plan, folder = Path(d) / "plan.json", Path(d) / "out"
            plan.write_text(json.dumps({"blocks": blocks, "rules": ["none", "place"], "order": "t"}), encoding="utf-8")
            command = [sys.executable, "-B", "-X", "utf8", str(HERE / "stand110.py"), str(plan), str(folder), "--lanes", "1"]
            self.assertEqual(subprocess.run(command, capture_output=True, timeout=100).returncode, 0)
            runs = folder / "runs_0_0.jsonl"
            whole = runs.read_text(encoding="utf-8").splitlines(keepends=True)
            self.assertEqual(len(whole), 4)
            runs.write_text("".join(whole[:2]) + whole[2][:200], encoding="utf-8", newline="\n")
            self.assertNotEqual(subprocess.run(command, capture_output=True, timeout=100).returncode, 0)      # без --resume папка не трогается
            self.assertEqual(subprocess.run(command + ["--resume"], capture_output=True, timeout=100).returncode, 0)
            data = score110.load(plan, folder)
            self.assertEqual((len(data["blocks"]), len(data["rows"]), data["attempts"]), (2, 4, 4))


if __name__ == "__main__":
    unittest.main()
