"""Проверки на готовых модулях вариантов. Пути задаются переменными среды MAIN96 (копия main) и PLACES96 (файл мест двоичных модулей)."""
import json
import os
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
sys.dont_write_bytecode = True
import adapt96
import closure96
import predict96
import record96
import score96
import views96
from plan96 import build
from script96 import timeline

READY = "MAIN96" in os.environ and "PLACES96" in os.environ


@unittest.skipUnless(READY, "модули вариантов не указаны: задайте MAIN96 и PLACES96; остальные проверки от них не зависят")
class Variants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ["MAIN96"])
        cls.fac = closure96.load(root, json.loads(Path(os.environ["PLACES96"]).read_text(encoding="utf-8")))
        cls.schema = adapt96.Schema(str(root / closure96.LAB))
        cls.rows = [(r, s) for r, s in zip(*(x["rows"] for x in build("6" * 32))) if not r["reserve"]]

    def test_every_loaded_module_is_listed(self):
        """Всё, что загружено из копии main, названо в variants96.json: значит, сверено до загрузки."""
        root = Path(os.environ["MAIN96"]).resolve()
        listed = json.loads((HERE / "variants96.json").read_text(encoding="utf-8"))["files"]
        loaded = [Path(m.__file__).resolve() for m in list(sys.modules.values()) if getattr(m, "__file__", None)]
        inside = {p.relative_to(root).as_posix() for p in loaded if root in p.parents}
        self.assertGreater(len(inside), 5)
        self.assertLessEqual(inside, set(listed))

    def test_golden_set(self):
        self.assertEqual(predict96.golden(self.fac), json.loads((HERE / "golden96.json").read_text(encoding="utf-8")))

    def test_planned_answers_equal_the_answers_on_a_quiet_record(self):
        """Два независимых пути: плановые отметки без записи и искусственная запись без шума через adapt96."""
        for part in (1, 2, 3, 4):
            r, s = next(x for x in self.rows if x[0]["part"] == part and (part != 2 or any(w.get("new_after_pause") for w in x[1]["work"])))
            planned = predict96.answers(self.fac, {"rows": [r]}, {"rows": [s]}, {part})[str(r["row"])]
            opened, closed = record96.simulate(r, s, timeline(r, s))
            live = score96.lanes({v: adapt96.forecast(opened, self.schema, f) for v, f in self.fac.items()}, closed, s)
            self.assertEqual({k: planned[k] for k in live}, live, part)

    def test_late_message_changes_nothing_before_it_comes(self):
        r, s = next(x for x in self.rows if x[0]["part"] == 2 and any(w.get("new_after_pause") for w in x[1]["work"]))
        opened, _ = record96.simulate(r, s, timeline(r, s), 2)
        came = [e["t_ns"] for e in opened["events"] if e["kind"] == "work_start"][1]
        early = [e["ref"] for e in opened["events"] if e["kind"] == "request" and e["t_ns"] < came]
        for v, f in self.fac.items():
            got = adapt96.forecast(opened, self.schema, f)
            self.assertEqual([got["late"][x] for x in early], [got["hidden"][x] for x in early], v)

    def test_plans(self):
        """Заглушка всегда отвечает «все фазы»: на каждом плане phase совпадает с direct и расходится с opens."""
        class Silent:
            disabled = False
            issue, finish = (lambda self, *a, **k: 63), (lambda self, *a, **k: True)
        table = predict96.plans({"V329N": Silent}, 2)["plans"]
        rows = [[x.strip() for x in line.strip("|").split("|")][1:] for line in table.splitlines()[2:]]
        self.assertEqual(rows, [["32"] * 5, ["0"] * 5, ["32"] * 5, ["0"] * 5])

    def test_losses_are_forecast_for_every_mask(self):
        r, s = next(x for x in self.rows if x[0]["part"] == 3)
        opened, _ = record96.simulate(r, s, timeline(r, s), 2)
        got = adapt96.forecast(opened, self.schema, self.fac["V329N"], s["seeds"]["loss"])
        self.assertEqual(len(got), len(views96.OPEN_VIEWS["assignment"]) + 21)                  # 4 доли по 5 масок и маска first


class Foreign(unittest.TestCase):
    def test_changed_files_of_variants_are_refused(self):
        """Изменён текст, таблица, свой модуль или двоичный модуль, либо файла нет: варианты не собираются. Концы строк в текстах не важны."""
        with tempfile.TemporaryDirectory() as place, mock.patch.object(closure96, "HERE", Path(place)):
            root = Path(place)
            for name in ("a.py", "b.json", "own96.py", "core.pyd"):
                (root / name).write_bytes(name.encode() + b"\n")
            sha = lambda name: sha256((root / name).read_bytes()).hexdigest()
            listed = {"files": {n: {"sha256_lf": sha(n)} for n in ("a.py", "b.json")}, "variants": {"V": {"own": {"own96.py": sha("own96.py")}}}, "modules": {"core": {"binary_sha256": sha("core.pyd")}}}
            (root / "variants96.json").write_text(json.dumps(listed), encoding="utf-8")
            places = {"core": str(root / "core.pyd")}
            self.assertEqual(closure96.foreign(root, places), [])
            for name, want in (("a.py", "a.py"), ("b.json", "b.json"), ("own96.py", "own96.py"), ("core.pyd", "core")):
                old = (root / name).read_bytes()
                (root / name).write_bytes(old + b" ")
                with self.assertRaisesRegex(ValueError, want + "$"):
                    closure96.load(root, places)
                (root / name).write_bytes(old)
            (root / "a.py").write_bytes(b"a.py\r\n")
            self.assertEqual(closure96.foreign(root, places), [])
            (root / "a.py").unlink()
            self.assertEqual([Path(x).name for x in closure96.foreign(root, places)], ["a.py"])


if __name__ == "__main__":
    unittest.main()
