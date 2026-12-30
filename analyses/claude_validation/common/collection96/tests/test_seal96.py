"""Печати: порядок, подмена, отбор записей программой, журнал запусков, закрытое в открытом, допуск части 4. Всё во временной папке, записи искусственные."""
import hashlib
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import record96
import seal96 as s
import views96
from plan96 import build, dump, joint
from script96 import timeline

KEEPER, OTHER = "a1" * 32, "b2" * 32
COUNTS = {"checks": {"no_cue_alarm": True}, "free80": {"pairs": 48, "late": 1}, "differing": {"sequences": 32, "differ": 8}}
OPENED, SEALED = build(joint(KEEPER, OTHER))
ROWS = {r["row"]: (r, z) for r, z in zip(OPENED["rows"], SEALED["rows"])}
FREE = [b for b in dict.fromkeys(r["block"] for r in OPENED["rows"] if r["part"] == 3 and r["cell"]["timing"] == "free20" and not r["reserve"])][:3]
SPARE = s.substitute(OPENED, {FREE[1]: "проба"})[0]["by"]                    # чем план предписывает заменить вторую пару
SECOND = s.substitute(OPENED, {FREE[1]: "проба", SPARE: "проба"})[0]["by"]   # а если и запасная негодна
FOURTH = next(r["block"] for r in OPENED["rows"] if r["part"] == 4)
PROGRAMS = sorted(p.name for p in ROOT.glob("*96.py"))
TEXTS = {k: sorted(v) for k, v in s.REQUIRED.items()}


def simulated(block, noise=1):
    return [(*record96.simulate(r, z, timeline(r, z), noise * 5000 + r["row"]), r, z) for r, z in ROWS.values() if r["block"] == block]


def planned(opened, sealed, lines):
    """Ответы на плановых отметках нужного строения: у каждого варианта на каждый запрос все фазы."""
    return {str(r["row"]): {k: dict.fromkeys(s.VARIANTS, "3f" * len(x)) for k, (x, _) in s.lanes(r, z, lines[r["row"]]).items()} for r, z in zip(opened["rows"], sealed["rows"])}


MADE, LINES = {b: simulated(b) for b in (*FREE, SPARE, SECOND, FOURTH)}, {n: timeline(*x) for n, x in ROWS.items()}
PLANNED = planned(OPENED, SEALED, LINES)


def spoil(run):
    """Потеряна одна квитанция: такую запись проверка не принимает."""
    opened, *rest = json.loads(json.dumps(run))
    opened["events"].remove(next(e for e in opened["events"] if e["kind"] == "receipt"))
    return [opened, *rest]


class Seals(unittest.TestCase):
    def setUp(self):
        place = tempfile.TemporaryDirectory()
        self.addCleanup(place.cleanup)
        self.root, self.box, self.folder = (Path(place.name) / n for n in ("root", "box", "seals"))
        self.last = {}                                                                  # папка последней записи в каждой папке записей
        ready = mock.patch.object(s, "timeline", lambda row, sealed: LINES[row["row"]] if ROWS[row["row"]] == (row, sealed) else timeline(row, sealed))
        ready.start()                                                                   # сценарии пробного плана построены один раз
        self.addCleanup(ready.stop)
        for d in (self.root / "forecasts", self.box, self.folder):
            d.mkdir(parents=True)
        for name in (*PROGRAMS, *(n for names in TEXTS.values() for n in names)):
            shutil.copy(ROOT / name, self.root / name)
        s.save(self.root / "probe.json", {"passed": True, "plan_sha256": "0" * 64})
        (self.root / "plan.json").write_bytes(dump(OPENED))
        for name, body in zip(("plan123.json", "plan4.json"), s.split(SEALED, OPENED)):
            (self.box / name).write_text(json.dumps(body), encoding="utf-8")
        (self.box / "sealed.json").write_bytes(dump(SEALED))
        for name, body in zip(("answers123.json", "answers4.json"), s.split(PLANNED, OPENED)):
            (self.box / name).write_text(json.dumps(body), encoding="utf-8")
        self.spec = {"files": {**TEXTS, "plan": ["plan.json"], "programs": PROGRAMS, "probe": ["probe.json"]},
                     "open_plan": "plan.json", "variants": list(s.VARIANTS), "closed": ["sealed.json", "plan123.json", "plan4.json", "answers123.json", "answers4.json"],
                     "origin": {"keeper_sha256": hashlib.sha256(KEEPER.encode()).hexdigest(), "other": OTHER}}

    def before(self):
        return s.seal_before(self.root, self.folder, self.box, self.spec, KEEPER)

    def after(self, folder="first", stage="after", incomplete=True):
        return s.seal_after(self.root, self.folder, self.box, folder, stage, incomplete)

    def seal(self):
        return s.seal_forecasts(self.root, self.folder, self.box, "forecasts")

    def note(self, row, folder="first"):
        """Строка журнала так, как её вносит программа записи."""
        (self.box / folder).mkdir(exist_ok=True)
        return s.note_launch(OPENED, self.box / folder, {4} if folder == "fourth" else {1, 2, 3}, s.digest(self.folder / f"{'part4' if folder == 'fourth' else 'before'}.json"), row, self.last.get(folder))

    def force(self, row, folder="first"):
        """Строка журнала в обход note_launch: правильная цепочка, но правила очереди не проверены."""
        (self.box / folder).mkdir(exist_ok=True)
        path = self.box / folder / s.LAUNCHES
        rows, prints, _ = s.journal(self.box / folder, s.digest(self.folder / "before.json"))
        with path.open("ab") as f:
            f.write(json.dumps({"launch": len(rows) + 1, "previous": prints[-1], "record": s.record_print(self.box / folder / self.last[folder]) if rows else None, "row": row}).encode() + b"\n")
        return len(rows) + 1

    def save(self, *blocks, folder="first", spoiled=(), note=None, runs=slice(None)):
        """Запуски названных блоков в этом порядке: строка журнала, затем папка записи. В блоках spoiled испорчена первая запись."""
        for b in blocks:
            for i, x in list(enumerate(MADE[b]))[runs]:
                x = json.loads(json.dumps(spoil(x) if b in spoiled and i == 0 else x))
                x[1]["launch"] = (note or self.note)(x[2]["row"], folder)
                record96.save(self.box / folder / x[0]["record"], *x)
                self.last[folder] = x[0]["record"]

    def forecasts(self):
        found = {}
        for p in (self.root / "open").glob("*/open.json"):
            j = s.load(p)
            if j["record"] not in {x[0]["record"] for x in MADE[FOURTH]}:
                size = sum(e["kind"] == "request" for e in j["events"])
                found[j["record"]] = dict.fromkeys((*views96.OPEN_VIEWS[views96.registry(j)], *s.LOSS_VIEWS), "3f" * size)
        for v in self.spec["variants"]:
            (self.root / "forecasts" / f"{v}.json").write_text(json.dumps(found), encoding="utf-8")
        return found

    def until(self, stage):
        """Все шаги до названного; возвращает опубликованные отпечатки."""
        marks = {}
        steps = {"before": self.before, "after": lambda: (self.save(*FREE), self.after())[1], "forecasts": lambda: (self.forecasts(), self.seal())[1],
                 "opened": lambda: s.open_closed(self.root, self.folder, self.box, "plan123.json", [marks[k] for k in s.PUBLISHED["opened"]]),
                 "part4": self.admit,
                 "after4": lambda: (self.save(FOURTH, folder="fourth"), self.after("fourth", "after4"))[1],
                 "opened4": lambda: s.open_closed(self.root, self.folder, self.box, "plan4.json", [marks[k] for k in s.PUBLISHED["opened4"]], "opened4", KEEPER)}
        for name in s.STAGES[:s.STAGES.index(stage)] if stage else s.STAGES:
            marks[name] = steps[name]()
        return marks

    def admit(self):
        """В тестах записаны три пары, настоящее условие полноты не выполнено: оно проверено отдельно (test_part4_gate)."""
        with mock.patch.object(s.decide96, "gate", return_value=[]):
            return s.admit_part4(self.root, self.folder, COUNTS)

    def refused(self, text, f, *args):
        with self.assertRaises(s.Refused) as e:
            f(*args)
        self.assertIn(text, str(e.exception))


class Order(Seals):
    def test_whole_chain(self):
        self.assertEqual(list(self.until(None)), list(s.STAGES))
        files = list((self.root / "open").glob("*/open.json"))
        self.assertEqual((len(files), {p.stat().st_mtime for p in [*files, self.root / s.LOSSES]}), (6 + 8, {s.FILE_TIME}))
        after = s.load(self.folder / "after.json")
        self.assertEqual((len(after["open"]), {x["by"] for x in after["replaced"]}, after["skipped"], set(FREE) & {*after["missing"], *(x["block"] for x in after["replaced"])}), (6 + 1, {None}, [], set()))
        self.assertEqual(len(after["missing"]), len({r["block"] for r in OPENED["rows"] if not r["reserve"] and r["part"] < 4}) - 3)
        done = s.evidence(self.root, self.folder, self.box, "opened4")
        self.assertEqual(sorted(done), sorted(s.STAGES))

    def test_open_part_says_nothing_about_rows(self):
        """До вскрытия другая сторона видит ведомость, open/ и losses.json. В ведомости нет отпечатков строк плана, по которым запись находится в плане."""
        self.until("forecasts")
        text = (self.folder / "after.json").read_text(encoding="utf-8")
        rows = [p for p in (self.box / "first").glob("*/row_*.json")]
        self.assertEqual(len(rows), 12)
        self.assertFalse([p.name for p in rows if s.digest(p) in text or p.parent.name in text and "row_" in text])
        listed = s.load(self.box / "closed_after.json")
        self.assertTrue(all(s.digest(self.box / n) == x for n, x in listed.items()) and {Path(n).name for n in listed} == {*record96.NAMES, s.LAUNCHES})
        self.assertEqual(s.digest(self.box / "closed_after.json"), s.load(self.folder / "after.json")["closed"])
        seeds = s.load(self.root / s.LOSSES)
        self.assertEqual(seeds, {x[0]["record"]: x[3]["seeds"]["loss"] for b in FREE for x in MADE[b]})

    def test_forecasts_after_opening_are_refused(self):
        self.until("part4")
        (self.folder / "forecasts.json").unlink()
        self.refused("порядок нарушен", self.seal)

    def test_opening_and_scoring_need_the_previous_steps(self):
        marks = self.until("forecasts")
        self.refused("нет ведомости forecasts", s.open_closed, self.root, self.folder, self.box, "plan123.json", list(marks.values()))
        self.refused("нет ведомости forecasts", s.evidence, self.root, self.folder, self.box, "opened")

    def test_stage_is_sealed_once(self):
        self.until("after")
        self.refused("уже есть", self.before)

    def test_part4_gate(self):
        """Полноту части 3 программа берёт из ведомости: слово в счётчиках её не заменяет. Недостающие блоки частей 1 и 2 допуску не мешают."""
        self.until("part4")
        self.refused("part3_complete", s.admit_part4, self.root, self.folder, {**COUNTS, "checks": {**COUNTS["checks"], "part3_complete": True}})
        block = {n: next(r["block"] for r in OPENED["rows"] if r["part"] == n and not r["reserve"]) for n in (1, 2, 3)}
        for k, (missing, more, text) in enumerate((([], {}, None), ([block[1], block[2]], {}, None), ([block[3]], {}, "part3_complete"), ([], {"free80": {"pairs": 48, "late": 2}}, "free80"),
                                                   ([], {"free80": {"pairs": 47, "late": 0}}, "free80"), ([], {"checks": {"no_cue_alarm": False}}, "no_cue_alarm"))):
            folder, last = self.folder / f"case{k}", None
            folder.mkdir()
            for stage, body in zip(s.STAGES, ({"open_plan": "plan.json"}, {"missing": missing}, {}, {})):
                last = s.put(folder, stage, {"previous": last, **body})
            with mock.patch.object(s, "unchanged"):
                if text:
                    self.refused(text, s.admit_part4, self.root, folder, {**COUNTS, **more})
                else:
                    s.admit_part4(self.root, folder, {**COUNTS, **more})
                    self.assertEqual(s.load(folder / "part4.json")["counts"]["checks"], {"part3_complete": True, "forecasts_before_opening": True, "no_cue_alarm": True})

    def test_counts_are_computed_by_the_command(self):
        """Команда part4 файла со счётчиками не принимает: их считает score96.admission по запечатанному."""
        import score96
        with mock.patch.object(score96, "admission", return_value=COUNTS) as f, mock.patch.object(s, "admit_part4", return_value="отпечаток") as g, mock.patch("builtins.print"):
            self.assertEqual(s.main(["part4", "корень", "ведомости", "закрытый", "записи", "план", "ответы"]), 0)
        self.assertEqual((f.call_args.args, g.call_args.args), (("корень", "ведомости", "закрытый", "записи", "план", "ответы"), ("корень", "ведомости", COUNTS)))

    def test_probe_is_needed(self):
        for body in ({"passed": False, "plan_sha256": "0" * 64}, {"passed": True, "plan_sha256": s.digest(self.root / "plan.json")}):
            s.save(self.root / "probe.json", body)
            self.refused("проба", self.before)

    def test_scoring_without_the_files_of_part4(self):
        """У другой стороны после первого вскрытия нет строк части 4, ответов на них и плана целиком: счёт возможен, отсутствующее названо. Записи нужны все."""
        self.until("part4")
        for name in ("sealed.json", "plan4.json", "answers4.json"):
            (self.box / name).unlink()
        self.refused("нет файла", s.evidence, self.root, self.folder, self.box, "opened")
        absent = []
        s.evidence(self.root, self.folder, self.box, "opened", absent)
        self.assertEqual(sorted(absent), ["answers4.json", "plan4.json", "sealed.json"])
        next((self.box / "first").glob("*/closed.json")).unlink()
        self.refused("нет файла", s.evidence, self.root, self.folder, self.box, "opened", [])


class Changes(Seals):
    def test_changed_open_files(self):
        self.until("forecasts")
        self.forecasts()
        journal = sorted(p.relative_to(self.root).as_posix() for p in (self.root / "open").glob("*/open.json"))[0]
        for name in ("plan96.py", "plan.json", "probe.json", s.LOSSES, journal):
            old = (self.root / name).read_bytes()
            (self.root / name).write_bytes(old + b" ")
            self.refused("изменён файл " + name, self.seal)
            (self.root / name).write_bytes(old)
        self.seal()

    def test_other_program_is_running(self):
        """В рабочем корне и в составе одна программа, а исполняется другая, или программа в составе не названа."""
        (self.root / "rules96.py").write_text("# правила подменены\n", encoding="utf-8")
        self.refused("исполняется не та программа", self.before)
        shutil.copy(ROOT / "rules96.py", self.root / "rules96.py")
        self.spec["files"]["programs"] = PROGRAMS[1:]
        self.refused(PROGRAMS[0], self.before)

    def test_foreign_module_beside_the_programs(self):
        """Чужой модуль рядом с программами мог бы подменить модуль стандартной библиотеки, другой список вариантов: сами варианты."""
        own = {k: {n: s.digest(ROOT / n) for n in names} for k, names in (("programs", PROGRAMS), ("variants", TEXTS["variants"]))}
        s.running(own)
        place = self.root / "copy"
        place.mkdir()
        for name in (*PROGRAMS, *TEXTS["variants"]):
            shutil.copy(ROOT / name, place / name)
        with mock.patch.object(s, "__file__", str(place / "seal96.py")):
            s.running(own)
            for name in ("json.py", "numpy/__init__.py", "x.pyd", "statistics.pyc", "random/__init__.pyc"):
                (place / name).parent.mkdir(exist_ok=True)
                (place / name).write_bytes(b"")
                self.refused(name.split("/")[0], s.running, own)
                (place / name).unlink()
            for name in TEXTS["variants"]:
                (place / name).write_text("{}", encoding="utf-8")
                self.refused(name, s.running, own)
                shutil.copy(ROOT / name, place / name)
            s.running(own)

    def test_required_files_and_variants(self):
        """Тексты, список вариантов и контрольный набор обязательны, перечень вариантов тот же, что у программы сборки."""
        for kind, names in TEXTS.items():
            for name in names:
                self.refused(name, s.seal_before, self.root, self.folder, self.box, {**self.spec, "files": {**self.spec["files"], kind: [n for n in names if n != name]}}, KEEPER)
        for variants in (["V329N"], [*s.VARIANTS, "V400"], [v for v in s.VARIANTS if v != "V329N"]):
            self.refused("список вариантов", s.seal_before, self.root, self.folder, self.box, {**self.spec, "variants": variants}, KEEPER)

    def test_parts_are_prepared_before(self):
        """Без отдельных строк плана и ответов обеих частей печать до сбора не ставится: добавить их потом нельзя."""
        for name, text in (("plan123.json", "строк плана частей 1-3"), ("plan4.json", "строк плана части 4"), ("answers123.json", "отметках частей 1-3"), ("answers4.json", "отметках части 4")):
            self.refused(text, s.seal_before, self.root, self.folder, self.box, {**self.spec, "closed": [n for n in self.spec["closed"] if n != name]}, KEEPER)
        whole = s.load(self.box / "answers4.json")
        row = next(iter(whole))
        for bad in ({}, {n: x for n, x in whole.items() if n != row}, {**whole, row: {}}, {**whole, row: {"0": whole[row]["0"]}}, {**whole, row: {k: {v: x[2:] for v, x in by.items()} for k, by in whole[row].items()}},
                    {**whole, row: {k: {v: x for v, x in by.items() if v != "V329N"} for k, by in whole[row].items()}}):
            s.save(self.box / "answers4.json", bad)
            self.refused("отметках части 4", self.before)
        s.save(self.box / "answers4.json", whole)
        opened, sealed = build("c3" * 32)
        other = planned(opened, sealed, {r["row"]: timeline(r, z) for r, z in zip(opened["rows"], sealed["rows"])})
        s.save(self.box / "answers123.json", s.split(other, opened)[0])
        self.refused("отметках частей 1-3", self.before)                                # номера строк те же, план другой
        s.save(self.box / "answers123.json", s.split(PLANNED, OPENED)[0])
        self.before()

    def test_scoring_reads_the_sealed_folder(self):
        """Копия папки записей с правлеными отметками счёту не подходит, даже если рядом лежит запечатанная."""
        self.until("part4")
        done = s.evidence(self.root, self.folder, self.box, "opened")
        self.assertEqual(s.sealed_folder(done, "after", "first"), "first")
        for name in ("copy", "first/..", "./copy", str(self.box / "first")):
            self.refused("не та, что запечатана", s.sealed_folder, done, "after", name)

    def test_changed_closed_files(self):
        """Закрытый план и ответы запечатаны до сбора, записи после него: подмена видна на каждом следующем шаге, в том числе в открытом журнале у хранителя."""
        self.until("after")
        self.save(*FREE)
        old = (self.box / "answers4.json").read_bytes()
        (self.box / "answers4.json").write_text("[]", encoding="utf-8")
        self.refused("закрытая часть: изменён", self.after)
        (self.box / "answers4.json").write_bytes(old)
        marks = [s.digest(self.folder / "before.json"), self.after()]
        self.forecasts()
        marks.append(self.seal())
        args = (self.root, self.folder, self.box, "plan123.json", marks)
        for name in ("closed.json", "open.json", "row_sealed.json"):
            path = next((self.box / "first").glob("*/" + name))
            old = path.read_bytes()
            path.write_bytes(old + b" ")
            self.refused("закрытая часть: изменён", s.open_closed, *args)
            path.write_bytes(old)
        s.open_closed(*args)
        s.evidence(self.root, self.folder, self.box, "opened")
        for path in (path, self.box / "closed_after.json", self.box / "first" / s.LAUNCHES):
            old = path.read_bytes()
            path.write_bytes(old + b" ")
            self.refused("закрытая часть: изменён", s.evidence, self.root, self.folder, self.box, "opened")
            path.write_bytes(old)

    def test_changed_forecast_and_rewritten_chain(self):
        marks = self.until("opened")
        path = self.root / "forecasts" / "V329.json"
        found = s.load(path)
        by = next(iter(found.values()))
        by["first"] = "01" + by["first"][2:]
        path.write_text(json.dumps(found), encoding="utf-8")
        args = (self.root, self.folder, self.box, "plan123.json")
        self.refused("прогнозы: изменён", s.open_closed, *args, list(marks.values()))
        (self.folder / "forecasts.json").unlink()
        self.seal()                                                  # цепочка снова цела, но отпечаток уже опубликован
        self.refused("опубликованных", s.open_closed, *args, list(marks.values()))

    def test_line_ends_do_not_matter(self):
        self.until("after")
        text = (self.root / "plan.json").read_bytes()
        (self.root / "plan.json").write_bytes(text.replace(b"\n", b"\r\n"))
        self.save(*FREE)
        self.after()

    def test_closed_plan_is_the_sealed_one(self):
        marks = list(self.until("opened").values())
        (self.box / "other.json").write_bytes((self.box / "plan123.json").read_bytes() + b" ")
        self.refused("не входит в запечатанную", s.open_closed, self.root, self.folder, self.box, "other.json", marks)
        self.refused("не те, что нужны", s.open_closed, self.root, self.folder, self.box, "plan4.json", marks)      # строки части 4 при первом вскрытии не отдаются

    def test_origin(self):
        """Число хранителя проверяется и до сбора, и при раскрытии. Подобранный план виден сразу."""
        self.refused("не то, чей отпечаток", s.seal_before, self.root, self.folder, self.box, self.spec, OTHER)
        self.refused("план построен не из объявленных чисел", s.seal_before, self.root, self.folder, self.box, {**self.spec, "origin": {**self.spec["origin"], "other": "c3" * 32}}, KEEPER)
        for origin in ({"keeper_sha256": "нет", "other": OTHER}, {"other": OTHER}):
            self.refused("не объявлены числа", s.seal_before, self.root, self.folder, self.box, {**self.spec, "origin": origin}, KEEPER)
        self.refused("нет закрытого плана", s.seal_before, self.root, self.folder, self.box, {**self.spec, "closed": ["plan123.json", "plan4.json", "answers4.json"]}, KEEPER)
        marks = list(self.until("opened4").values())
        self.assertNotIn(KEEPER, (self.folder / "before.json").read_text(encoding="utf-8"))
        args = (self.root, self.folder, self.box, "plan4.json", [marks[s.STAGES.index(k)] for k in s.PUBLISHED["opened4"]], "opened4")
        self.refused("не то, чей отпечаток", s.open_closed, *args, OTHER)
        s.open_closed(*args, KEEPER)


class Collected(Seals):
    """Записи принимает и заменяет программа. Прогнозов на её входе нет.

    Записаны три пары, остальные блоки до третьей из них пропущены и тоже требуют замены: в проверках они отброшены (own)."""

    def setUp(self):
        super().setUp()
        self.start = self.before()

    def take(self):
        """Состояние сбора; из перечней оставлены только пары этих тестов."""
        found = s.collect(OPENED, self.box / "first", {1, 2, 3}, self.start)
        own = lambda x: (x["block"] if type(x) is dict else x) in (*FREE, SPARE, SECOND)
        return found | {k: [x for x in found[k] if own(x)] for k in ("replaced", "missing", "skipped", "waiting", "left", "unfinished")}

    def folder_of(self, block, i=0):
        return self.box / "first" / MADE[block][i][0]["record"]

    def test_replacement(self):
        """Испорченная пара заменена той запасной, которую предписывает план; она остаётся в закрытой части, причина в ведомости."""
        self.save(*FREE, SPARE, spoiled=[FREE[1]])
        self.after()
        after, listed = s.load(self.folder / "after.json"), s.load(self.box / "closed_after.json")
        used = [x for x in after["replaced"] if x["by"]]
        self.assertEqual([(x["block"], x["by"]) for x in used], [(FREE[1], SPARE)])
        self.assertIn("R17_LOSS", used[0]["reason"])
        self.assertEqual({x["reason"] for x in after["replaced"] if not x["by"]}, {"S1_MISSING"})              # пропущенные блоки
        names = {b: {x[0]["record"] for x in MADE[b]} for b in MADE}
        self.assertEqual({Path(n).parent.name for n in after["open"] if n != s.LOSSES}, names[FREE[0]] | names[FREE[2]] | names[SPARE])
        self.assertTrue(all(f"first/{n}/open.json" in listed for b in (*FREE, SPARE) for n in names[b]))

    def test_spoiled_spare_is_named_and_the_next_one_used(self):
        self.save(*FREE, SPARE, spoiled=[FREE[1], SPARE])
        self.assertEqual((self.take()["waiting"], FREE[1] in self.take()["missing"]), ([SECOND], True))
        self.save(SECOND)
        found = self.take()
        self.assertEqual(([(x["block"], x["by"]) for x in found["replaced"]], [x["block"] for x in found["skipped"]], found["waiting"]), ([(FREE[1], SECOND)], [SPARE], []))
        self.assertIn("R17_LOSS", found["skipped"][0]["reason"])

    def test_spare_out_of_turn_is_refused(self):
        """Первая запасная пара пропущена, записана вторая: выбрать удобную нельзя ни через note_launch, ни в обход."""
        self.save(*FREE, spoiled=[FREE[1]])
        self.refused("сейчас не назначен", self.note, MADE[SECOND][0][2]["row"])
        self.save(SECOND, note=self.force)
        self.refused("не по очереди", self.take)

    def test_unfinished_collection(self):
        """Не начатые блоки и не записанный запасной названы, ведомость без слова incomplete не пишется."""
        self.save(*FREE, spoiled=[FREE[1]])
        self.refused("сбор не закончен", self.after, "first", "after", False)
        found = s.state(self.root, self.folder, self.box, "first")
        self.assertEqual((found["принято записей"], SPARE in found["записать запасные блоки"], SECOND in found["записать запасные блоки"], list(found["негодные строки"]), found["запусков"]),
                         (4, True, False, [MADE[FREE[1]][0][2]["row"]], 6))
        self.assertIn("R17_LOSS", next(iter(found["негодные строки"].values())))
        self.after()
        after = s.load(self.folder / "after.json")
        self.assertEqual(([(x["block"], x["by"]) for x in after["replaced"] if x["block"] in FREE], FREE[1] in after["missing"]), ([(FREE[1], None)], True))

    def test_unfinished_block_is_not_replaced(self):
        """Пара записана наполовину: её дописывают, а не заменяют. После более позднего запуска вернуться к ней уже нельзя, и она заменяется."""
        self.save(FREE[0], runs=slice(1))
        found = self.take()
        self.assertEqual((found["unfinished"], found["waiting"], found["replaced"], FREE[0] in found["missing"], found["good"]), ([FREE[0]], [], [], True, {}))
        self.assertEqual(s.state(self.root, self.folder, self.box, "first")["не закончены блоки"], [FREE[0]])
        self.save(FREE[0], runs=slice(1, 2))
        self.assertEqual((self.take()["unfinished"], len(self.take()["good"])), ([], 2))
        self.save(FREE[1], runs=slice(1))
        self.save(FREE[2])
        found = self.take()
        self.assertEqual((found["unfinished"], [(x["block"], x["by"], x["reason"]) for x in found["replaced"]], found["waiting"]), ([], [(FREE[1], None, "S1_MISSING")], [SPARE]))
        self.refused("не в порядке плана", self.note, MADE[FREE[1]][1][2]["row"])
        self.save(SPARE, runs=slice(1))                                                 # запасная пара тоже может быть не закончена
        found = self.take()
        self.assertEqual((found["unfinished"], found["waiting"], [x["by"] for x in found["replaced"]], FREE[1] in found["missing"], len(found["good"])), ([SPARE], [], [None], True, 4))
        self.save(SPARE, runs=slice(1, 2))
        self.assertEqual(([x["by"] for x in self.take()["replaced"]], len(self.take()["good"])), ([SPARE], 6))

    def test_passed_over_block_is_replaced(self):
        self.save(FREE[0], FREE[2])
        found = self.take()
        self.assertEqual(([(x["block"], x["reason"]) for x in found["replaced"]], found["waiting"], found["left"]), ([(FREE[1], "S1_MISSING")], [SPARE], []))

    def test_launch_is_refused_in_advance(self):
        """note_launch не вносит строку, которой нет в этих частях плана, повторную, не по порядку и не назначенную запасную."""
        self.save(FREE[0], FREE[1])
        rows = {b: MADE[b][0][2]["row"] for b in MADE}
        for row, text in ((10 ** 6, "нет в этих частях"), (rows[FOURTH], "нет в этих частях"), (rows[FREE[0]], "уже запускалась"), (1, "не в порядке плана"), (rows[SPARE], "сейчас не назначен")):
            self.refused(text, self.note, row)
        self.assertEqual(len(s.journal(self.box / "first", self.start)[0]), 4)

    def test_torn_line(self):
        """Обрыв питания на записи строки журнала: check отказывает, следующий note_launch убирает недописанное и продолжает нумерацию."""
        self.save(FREE[0])
        path = self.box / "first" / s.LAUNCHES
        whole = path.read_bytes()
        path.write_bytes(whole + b'{"launch": 3, "prev')
        self.refused("не дописана", self.take)
        self.save(FREE[1])
        self.assertTrue(path.read_bytes().startswith(whole) and len(self.take()["good"]) == 4)
        path.write_bytes(path.read_bytes() + b"[]\n")
        self.refused("не продолжает предыдущую", self.take)

    def test_published_marks(self):
        """Отметка журнала, опубликованная по ходу сбора, покрывает и последнюю строку, и последнюю запись: повторённый запуск и отрезанный хвост видны."""
        self.save(FREE[0], FREE[1])
        path, mark = self.box / "first" / s.LAUNCHES, s.state(self.root, self.folder, self.box, "first")["отметка журнала"]
        whole, own = path.read_bytes(), self.folder_of(FREE[1], 1)
        self.assertEqual(mark, hashlib.sha256(f"{hashlib.sha256(whole.splitlines()[-1]).hexdigest()} {s.record_print(own)}".encode()).hexdigest())
        args = self.root, self.folder, self.box, "first", "after", True
        again = simulated(FREE[1], 2)[1]                                                 # тот же запуск повторён: строка журнала байт в байт прежняя
        again[1]["launch"] = 4
        shutil.rmtree(own)
        record96.save(self.box / "first" / again[0]["record"], *again)
        self.assertEqual(len(self.take()["good"]), 4)
        self.refused("отметки нет в журнале", s.seal_after, *args, [mark])
        shutil.rmtree(self.box / "first" / again[0]["record"])
        path.write_bytes(b"".join(whole.splitlines(keepends=True)[:-1]))
        self.last["first"] = MADE[FREE[1]][0][0]["record"]
        self.save(FREE[2])
        self.refused("отметки нет в журнале", s.seal_after, *args, [mark])
        s.seal_after(*args)                                                              # без отметки подмена не видна: об этом сказано в описании программы
        after = s.load(self.folder / "after.json")
        self.assertEqual((after["launches"], after["marks"], after["folder"]), (5, [], "first"))

    def test_record_changed_after_the_next_launch(self):
        """Отпечаток записи стоит в строке следующего запуска: подмена записи видна без всякой отметки, пара заменяется, причина названа."""
        self.save(*FREE)
        self.assertEqual((len(self.take()["good"]), self.take()["bad"]), (6, {}))
        mark = s.state(self.root, self.folder, self.box, "first")["отметка журнала"]
        path = self.folder_of(FREE[1]) / "closed.json"
        path.write_bytes(path.read_bytes() + b" ")
        found = self.take()
        self.assertEqual(([(x["block"], x["reason"]) for x in found["replaced"]], found["bad"], found["marks"][-1]), ([(FREE[1], "C1_CHANGED")], {MADE[FREE[1]][0][2]["row"]: ["C1_CHANGED"]}, mark))

    def test_previous_record_is_named(self):
        """Программа записи называет папку предыдущего запуска; чужая папка: отказ, забытая: запись негодна уже при первой проверке."""
        self.save(FREE[0])
        self.last["first"] = MADE[FREE[0]][0][0]["record"]
        self.refused("не от предыдущего запуска", self.note, MADE[FREE[1]][0][2]["row"])
        self.last["first"] = None
        self.save(FREE[1])
        self.assertEqual(self.take()["bad"], {MADE[FREE[0]][1][2]["row"]: ["C1_CHANGED"]})

    def test_unreadable_and_lost_records_are_replaced(self):
        self.save(*FREE, SPARE, spoiled=[FREE[1]])
        for spoil_it in (lambda p: (p / "closed.json").write_text("{", encoding="utf-8"), lambda p: (p / "row_open.json").unlink(), shutil.rmtree):
            spoil_it(self.folder_of(FREE[1]))
            found = self.take()
            self.assertEqual([(x["block"], x["by"], x["reason"]) for x in found["replaced"]], [(FREE[1], SPARE, "C1_CHANGED, S1_MISSING")])
            self.assertEqual(len(found["good"]), 6)

    def test_launches(self):
        """Журнал запусков: удалённая, повторная, переставленная строка и запись без строки видны; начать журнал до печати нельзя."""
        self.save(*FREE)
        path = self.box / "first" / s.LAUNCHES
        lines = path.read_bytes().splitlines(keepends=True)
        for broken in (lines[1:], lines[:2] + lines[3:], [lines[1], lines[0], *lines[2:]], lines + lines[-1:]):
            path.write_bytes(b"".join(broken))
            self.refused("не продолжает предыдущую", self.take)
        path.write_bytes(b"".join(lines[:-1]))
        self.refused("такого запуска в журнале нет", self.take)
        path.write_bytes(b"".join(lines))
        self.assertEqual(len(self.take()["good"]), 6)
        self.refused("не продолжает предыдущую", s.collect, OPENED, self.box / "first", {1, 2, 3}, "0" * 64)
        closed = s.load(self.folder_of(FREE[2]) / "closed.json")
        closed["launch"] += 1
        (self.folder_of(FREE[2]) / "closed.json").write_text(json.dumps(closed), encoding="utf-8")
        self.refused("номер запуска не тот", self.take)

    def test_order_of_runs(self):
        self.save(FREE[1], FREE[0], note=self.force)
        self.refused("не в порядке плана", self.take)

    def test_what_the_keeper_may_not_do(self):
        self.save(*FREE)
        self.save(SPARE, note=self.force)
        self.refused("без надобности", self.take)                                       # запасная пара записана, хотя замена не нужна

    def test_second_record_of_one_row(self):
        self.save(*FREE)
        second = simulated(FREE[0], 2)[0]
        record96.save(self.box / "first" / second[0]["record"], *second)
        self.refused("записана дважды", self.take)                                      # выбор лучшего из двух запусков
        shutil.rmtree(self.box / "first" / second[0]["record"])
        first = self.folder_of(FREE[0])
        first.rename(first.with_name("other"))
        self.refused("названа не по записи", self.take)
        first.with_name("other").rename(first)
        x = MADE[FOURTH][0]
        record96.save(self.box / "first" / x[0]["record"], *x)
        self.refused("такой строки в этих частях плана нет", self.take)

    def test_forecasts_cover_exactly_the_accepted_records(self):
        self.save(*FREE)
        self.after()
        found = self.forecasts()
        path, name = self.root / "forecasts" / "V329.json", next(iter(found))
        one = found[name]
        for bad in ({}, {k: v for k, v in found.items() if k != name}, {**found, "f" * 16: one}, {**found, name: {}}, {**found, name: {k: x for k, x in one.items() if k != "first"}},
                    {**found, name: {**one, "первая": one["first"]}}, {**found, name: {**one, "first": one["first"][2:]}}, {**found, name: {**one, "first": "00" + one["first"][2:]}},
                    {**found, name: {**one, "first": "40" + one["first"][2:]}}):
            path.write_text(json.dumps(bad), encoding="utf-8")
            self.refused("не те, что в открытой части", self.seal)
        path.write_text(json.dumps(found), encoding="utf-8")
        (self.root / "forecasts" / "V400.json").write_text("{}", encoding="utf-8")
        self.refused("списку вариантов", self.seal)


class Closed(Seals):
    def test_closed_in_open(self):
        self.until("after")
        self.save(*FREE)
        row = SEALED["rows"][700]
        for body in ((self.box / "plan4.json").read_bytes(), next((self.box / "first").glob("*/closed.json")).read_bytes(), json.dumps({"заметка": row["salt"]}).encode()):
            (self.root / "copy.bin").write_bytes(body)
            self.refused("в рабочем корне", self.after)
        (self.root / "copy.bin").unlink()
        self.after()
        self.forecasts()
        for body in ((self.box / "sealed.json").read_bytes(), next((self.box / "first").glob("*/row_open.json")).read_bytes()):
            (self.root / "copy.bin").write_bytes(body)
            self.refused("в рабочем корне", self.seal)

    def test_closed_words(self):
        path = self.root / "x.jsonl"
        names, values = s.RECORD_CLOSED, s.CLOSED_VALUES
        for line, want in (('{"stage": 3}', ["stage"]), ('{"purpose": "training"}', ["training"]), ('{"a": [{"role": 1}, "studied"]}', ["role", "studied"]), ('{"purpose": "sealed"}', [])):
            path.write_text(line, encoding="utf-8")
            self.assertEqual(s.closed_words(path, names, values), want)
        path.write_text('{"purpose": "routine"}\n{"purpose": "training"}', encoding="utf-8")       # часть 4: признак открыт контроллеру
        self.assertEqual(s.closed_words(path, names, values - set(s.PURPOSES)), [])

    def test_open_plan_with_purpose_is_refused(self):
        plan = json.loads(dump(OPENED))
        plan["rows"][0]["cell"]["purpose"] = "training"
        (self.root / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
        self.refused("в открытом плане", self.before)

    def test_part4_rows_stay_closed(self):
        first, last = s.split(SEALED, OPENED)
        self.assertEqual(len(first["rows"]) + len(last["rows"]), len(OPENED["rows"]))
        self.assertEqual([{ROWS[int(n)][0]["part"] for n in x} for x in s.split({str(n): 0 for n in ROWS}, OPENED)], [{1, 2, 3}, {4}])      # ответы делятся так же
        self.refused("не те, что нужны", s.check_rows, OPENED["rows"], SEALED["rows"], {1, 2, 3})
        changed = [dict(first["rows"][0], purpose=first["rows"][0]["purpose"][::-1]), *first["rows"][1:]]
        self.refused("не совпали", s.check_rows, OPENED["rows"], changed, {1, 2, 3})

    def test_paths(self):
        for name in ("../x", "C:/x", "a\\b", "/x", "нет.md"):
            self.refused("", s.inside, self.root, name)


if __name__ == "__main__":
    unittest.main()
