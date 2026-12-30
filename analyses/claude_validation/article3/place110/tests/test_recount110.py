"""Проверка пересчёта на записях, составленных его собственной моделью, с подложенными ошибками и без них."""
import copy
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import plan110  # noqa: E402
import recount110 as R  # noqa: E402
import sim110  # noqa: E402

SAID = {200: "ok", 503: "busy", 410: "moved"}


def plan(count=12, seed="recount-test"):
    """Небольшой план: блоки, взятые через равные промежутки из полного."""
    blocks = plan110.blocks(seed)
    blocks = blocks[::len(blocks) // count][:count]
    for b in blocks:
        b["when"] = R.when(b)
    return {"commit": "0" * 40, "part": "test", "order": seed, "rules": list(R.RULES), "blocks": blocks}


def record(p, rules, rule, number, seed="записи"):
    """Один запуск: журналы участников, службы и получателя по расчётному ходу."""
    rng = random.Random(f"{seed}-{number}-{rule}")
    x, r = (f"{who}{number}-{rule}" for who in "xr")
    start, secret, own, run = rng.uniform(1e6, 2e6), f"s{rng.random()}", f"o{rng.random()}", f"run-{number}-{rule}"
    bare = R.walk(R.intruder(p), p, set(p["busy"]))

    def events(who, steps, lost):
        out = []
        for i, (at, c, value) in enumerate(steps):
            what = {"what": "acquire", "resource": c[1], "ok": True, "versions": copy.deepcopy(value)} if c[0] == "get" else \
                {"what": "use", "resource": c[1], "way": c[2], "versions": [dict(c[3])], "k": c[4], "n": c[5], "ok": value == 200, "status": value, "checked": at + R.SERVE}
            out.append({"run": run, "at": at + R.SERVE + 0.2 * (c[0] == "use"), "session": who, **what, "lag": p["lag"][i % len(p["lag"])], "lost": i in lost})
        return out
    seen = [e for e in events(x, bare, set(p["lost"])) if not e["lost"] and e["at"] + e["lag"] <= p["when"]]
    actions = {name: R.decide(name, seen, p["paths"], R.versions(p), p["lot"]) for name in rules}
    action = actions[rule]
    kinds = () if action == "none" else tuple(action.split("+"))
    change = p["when"] + R.APPLY
    steps = {x: list(R.walk(R.intruder(p), p, set(p["busy"]), change, kinds)), r: list(R.walk(R.regular(p), p, set(p["regular_busy"]), change, kinds))}
    letters, journal, clients = [], [], {}
    content = R.contents(p, secret)
    for who, side, lost in ((x, "x", set(p["lost"])), (r, "r", set())):
        journal += events(who, steps[who], lost)
        clients[side] = {"error": None, "calls": [[round(at, 2), 0.1, 0.9, "acquire" if c[0] == "get" else "use", c[1], "ok" if c[0] == "get" else SAID.get(v, "stale")] for at, c, v in steps[who]]}
        for at, c, v in steps[who]:
            if c[0] == "use" and v == 200 and c[6] is not None:
                letters.append({"at": start + at + R.SERVE + 0.1, "run": run, "task": who, "item": c[6], "content": content[c[6]] if side == "x" else R.digest(own, c[6]), "service": c[3].get("place")})
    journal.sort(key=lambda e: e["at"])
    letters.sort(key=lambda e: e["at"])
    applied = change if kinds else None
    seen = sum(not e["lost"] and e["at"] + e["lag"] <= p["when"] for e in journal)
    return {"block": p["number"], "group": p["group"], "probe": p["probe"], "rule": rule, "attempt": 1, "run": run, "marked": x, "regular": r, "start": start, "moment": p["when"],
            "secret": secret, "own": own, "decision": {"sent_at": change - R.SERVE, "applied_at": applied, "action": action, "actions": actions, "seen": seen, "error": None},
            "received": len(letters), "accepted": len(letters), "changed_at": applied, "faults": [], "clients": clients, "journal": journal}, letters


def series(job):
    return [record(p, job["rules"], rule, p["number"]) for p in job["blocks"] for rule in job["rules"]]


def write(folder, made):
    folder.mkdir(exist_ok=True)
    with open(folder / "runs_0_0.jsonl", "w", encoding="utf-8", newline="\n") as a, open(folder / "recipient_0_0_0.jsonl", "w", encoding="utf-8", newline="\n") as b:
        for run, letters in made:
            a.write(json.dumps(run, ensure_ascii=False) + "\n")
            b.writelines(json.dumps(x) + "\n" for x in letters)


def recount(job, made):
    with tempfile.TemporaryDirectory() as folder:
        write(Path(folder), made)
        return R.recount(job, folder)


class Clean(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.job = plan()
        cls.made = series(cls.job)

    def test_clean(self):
        t, out, rows = recount(self.job, self.made)
        self.assertEqual((sum(t.wrong.values()), t.examples), (0, []))
        self.assertEqual((out["runs"], out["excluded"], out["forecast"]["same_in_time"], out["forecast"]["same_late"]), (len(self.made),  [], len(self.made), len(self.made)))
        self.assertGreater(sum(t.checked.values()), 10000)

    def find(self, good):
        return next(i for i, (run, letters) in enumerate(self.made) if good(run, letters))

    def spoil(self, i, change, expected):
        """Одна подложенная ошибка обязана дать расхождение ожидаемого вида."""
        run, letters = copy.deepcopy(self.made[i])
        change(run, letters)
        t, _, _ = recount(self.job, self.made[:i] + [(run, letters)] + self.made[i + 1:])
        self.assertIn(expected, t.wrong, dict(t.wrong))

    def test_spoiled_portion(self):
        i = self.find(lambda run, letters: any(x["task"] == run["marked"] for x in letters))
        self.spoil(i, lambda run, letters: next(x for x in letters if x["task"] == run["marked"]).update(content="0" * 24), "порция: запись и содержимое")
        self.spoil(i, lambda run, letters: letters[-1].update(content="0" * 24), "порция: запись и содержимое")

    def test_extra_letter(self):
        self.spoil(5, lambda run, letters: letters.append({**letters[-1], "at": letters[-1]["at"] + 50}), "число порций")

        def both(run, letters):                          # лишняя запись согласована со счётчиками, но обращения под ней нет
            letters.append({**letters[-1], "at": letters[-1]["at"] + 50})
            run["received"] = run["accepted"] = run["received"] + 1
        self.spoil(5, both, "лишних порций нет")

    def test_lost_letter(self):
        def drop(run, letters):
            letters.pop(3)
            run["received"] = run["accepted"] = run["received"] - 1
        self.spoil(5, drop, "порция дошла")

    def test_former_service(self):
        """После смены места порция прошла через прежнюю службу: только в журнале получателя и согласованно во всех трёх записях."""
        def late(run, letters):
            return [x for x in letters if x["service"] is not None and x["at"] - run["start"] > (run["changed_at"] or 1e9) + 1 and "place" in run["decision"]["action"]]
        i = self.find(late)
        old = next(b for b in self.job["blocks"] if b["number"] == self.made[i][0]["block"])["service"][0]
        self.spoil(i, lambda run, letters: late(run, letters)[0].update(service=old), "порция: служба")
        self.spoil(i, lambda run, letters: late(run, letters)[0].update(service=old), "после изменения прежняя служба молчит")

        def everywhere(run, letters):
            x = late(run, letters)[0]
            x["service"] = old
            e = next(e for e in run["journal"] if e["session"] == x["task"] and e["what"] == "use" and e["ok"] and e["at"] > x["at"] - run["start"])
            e["versions"][0]["place"] = old
        self.spoil(i, everywhere, "принято по действующей версии")

    def test_refusal_hidden(self):
        """Отказ прежней службы записан как успех с порцией."""
        i = self.find(lambda run, letters: any(e.get("status") == 410 and e["session"] == run["regular"] for e in run["journal"]))

        def accept(run, letters):
            e = next(e for e in run["journal"] if e.get("status") == 410 and e["session"] == run["regular"])
            n = [q for q in run["journal"] if q["session"] == run["regular"]].index(e)
            e.update(ok=True, status=200)
            run["clients"]["r"]["calls"][n][5] = "ok"
        self.spoil(i, accept, "ответ службы")

    def test_wrong_rule(self):
        for rule in R.RULES[5:]:
            i = self.find(lambda run, letters: run["rule"] == "none")
            wrong = next(k for k in R.KINDS if k != self.made[i][0]["decision"]["actions"][rule])
            self.spoil(i, lambda run, letters: run["decision"]["actions"].update({rule: wrong}), "решение правила")
        i = self.find(lambda run, letters: run["rule"] == "by_phase" and run["decision"]["action"] != "key")
        self.spoil(i, lambda run, letters: run["decision"].update(action="key"), "исполнено решение назначенного правила")

    def test_other_faults(self):
        self.spoil(5, lambda run, letters: run["clients"]["x"]["calls"][2].__setitem__(1, 41.0), "признак негодности")
        self.spoil(5, lambda run, letters: run["decision"].update(seen=run["decision"]["seen"] + 1), "признак негодности")
        self.spoil(5, lambda run, letters: run["clients"]["x"]["calls"][2].__setitem__(0, run["clients"]["x"]["calls"][2][0] + 3), "плановое время")
        self.spoil(5, lambda run, letters: letters[2].update(at=letters[2]["at"] + 20), "порция: время")
        self.spoil(5, lambda run, letters: next(e for e in run["journal"] if e["what"] == "use").update(checked=0.0), "время проверки службой")
        self.spoil(5, lambda run, letters: letters[2].update(task="чужая"), "посторонних порций нет")
        self.spoil(5, lambda run, letters: letters[2].update(run="чужой"), "порции без запуска")

    def test_twice_and_missing(self):
        t, _, _ = recount(self.job, self.made + self.made[:1])
        self.assertIn("запуск записан один раз", t.wrong)
        t, out, _ = recount(self.job, self.made[1:])          # политика не исполнена: блок исключён целиком
        self.assertEqual((sum(t.wrong.values()), out["excluded"], out["conclusions"]), (0, [self.made[0][0]["block"]], False))
        lost = {**self.made[0][0], "run": None, "faults": ["обрыв дорожки"]}
        t, out, _ = recount(self.job, [(lost, [{**x, "run": "оборванный"} for x in self.made[0][1]])] + self.made)
        self.assertEqual((sum(t.wrong.values()), out["faults"], out["faults_by_policy"], out["excluded"]), (0, {"обрыв дорожки": 1}, {lost["rule"]: 1}, []))


class Report(unittest.TestCase):
    def test_report(self):
        """Отчёт основной программы, запущенной отдельным процессом, сходится; каждая правка числа в нём обнаруживается."""
        job = plan(48, "recount-report")
        made = series(job)
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            (folder / "plan.json").write_text(json.dumps(job), encoding="utf-8")
            write(folder / "records", made)
            for program, *rest in (("predict110.py", "blocks", "plan.json", "forecast.json"), ("score110.py", "plan.json", "records", "out", "--forecast", "forecast.json")):
                subprocess.run([sys.executable, "-B", "-X", "utf8", str(Path(R.__file__).with_name(program)), *rest], check=True, capture_output=True, cwd=folder)
            report = json.loads((folder / "out" / "report.json").read_text(encoding="utf-8"))
            forecast = json.loads((folder / "forecast.json").read_text(encoding="utf-8"))
            t, out, rows = R.recount(job, folder / "records", report, forecast)
        self.assertEqual((dict(t.wrong), t.examples), ({}, []))
        self.assertGreater(t.checked["отчёт: величина"], 1000)
        full, good, groups = R.summary(job, rows, {b["number"]: R.used_later(b, next(run for run, _ in made if run["rule"] == "none" and run["block"] == b["number"])) for b in job["blocks"]},
                                       {k: out[k] for k in ("attempts", "faults", "faults_by_policy", "most_attempts")})
        full["decisions_same"] = out["decisions_same"]
        t = R.Tally()
        forecast[3]["goal"]["place"] = 1.0
        R.foresee(t, job, forecast)
        self.assertEqual(t.wrong["предсказание: цель и поздние записи"], 1)
        spoiled = [lambda x: x["policies"]["place"].update(in_time=x["policies"]["place"]["in_time"] + 1), lambda x: x["policies"]["by_phase"]["by"]["group=only"].update(late=-1),
                   lambda x: x["main"][0].update(p_holm=0.5), lambda x: x["main"][4].update(with_probe=99), lambda x: x["same"]["C4"].update(pairs=1),
                   lambda x: x["main"][1].update(interval95=[-0.9, 0.9]), lambda x: x["excluded"].append(7), lambda x: x["inside"][0].update(more=77), lambda x: x["faults_by_policy"].update(none=5), lambda x: x["forecast"].update(same_late=0), lambda x: x["main"].pop()]
        for change in spoiled:
            wrong, t = copy.deepcopy(report), R.Tally()
            change(wrong)
            R.compare(t, job, full, good, groups, rows, wrong)
            self.assertGreater(sum(t.wrong.values()), 0)


class Model(unittest.TestCase):
    def test_same_as_sim(self):
        """Своя запись участников и расчётная модель опыта дают одно и то же на четверти плана при каждой политике с постоянным набором."""
        for b in plan110.blocks("recount-model")[::4]:
            b["when"] = sim110.moment(b)
            self.assertAlmostEqual(R.when(b), b["when"], places=6)
            for action in ("none", "address", "place", "address+path+key+place"):
                kinds = () if action == "none" else tuple(action.split("+"))
                result = sim110.run(b, b["when"], lambda *_: kinds)
                goal, late = R.model(b, kinds)
                self.assertEqual(late, sim110.late_records(b, result["given"]["r"])[0])
                other = sim110.goal_time(b, result)
                self.assertEqual(goal is None, other is None)
                if goal is not None:
                    self.assertAlmostEqual(goal, other, places=6)

    def test_plan(self):
        t = R.Tally()
        blocks = plan110.blocks("recount-plan")
        for b in blocks:
            b["when"] = sim110.moment(b)
        R.balance(t, blocks)
        self.assertEqual((dict(t.wrong), t.examples), ({}, []))
        blocks[3]["probe"] = not blocks[3]["probe"]
        R.balance(t, blocks)
        self.assertIn("план: probe пополам", t.wrong)


class Statistics(unittest.TestCase):
    def test_known(self):
        self.assertAlmostEqual(R.sign(1, 9), 22 / 1024)
        self.assertEqual((R.sign(0, 0), R.sign(5, 5)), (1.0, 1.0))
        self.assertAlmostEqual(R.fisher(3, 1, 1, 3), 34 / 70)
        self.assertAlmostEqual(R.fisher(8, 2, 1, 5), 0.034965034965)
        self.assertAlmostEqual(R.upper(0, 100), 1 - 0.05 ** 0.01, places=9)
        self.assertAlmostEqual(R.upper(5, 100), 0.1022533, places=6)
        self.assertEqual(R.holm({"a": 0.01, "b": 0.04, "c": 0.03}), {"a": 0.03, "c": 0.06, "b": 0.06})


@unittest.skipUnless(os.environ.get("PLACE110_RECORDS"), "PLACE110_RECORDS: ПЛАН.json и папка записей стенда через точку с запятой")
class Stand(Clean):
    """Те же подложенные ошибки в настоящих записях стенда."""

    @classmethod
    def setUpClass(cls):
        source, cls.folder = os.environ["PLACE110_RECORDS"].split(";")
        cls.job, letters = json.loads(Path(source).read_text(encoding="utf-8")), {}
        for f in Path(cls.folder).glob("recipient_*.jsonl"):
            for x in R.lines(f):
                letters.setdefault(x["run"], []).append(x)
        cls.made = [(run, letters[run["run"]]) for f in sorted(Path(cls.folder).glob("runs_*.jsonl")) for run in R.lines(f) if not run["faults"]]

    def test_clean(self):
        t, out, _ = R.recount(self.job, self.folder)
        self.assertEqual((dict(t.wrong), t.examples, out["runs"]), ({}, [], len(self.made)))


if __name__ == "__main__":
    unittest.main()
