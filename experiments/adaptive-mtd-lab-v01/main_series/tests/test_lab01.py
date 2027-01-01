"""Проверка самой программы check_lab01.py: на верной копии расхождений нет, подменённые данные она замечает."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

LAB = Path(__file__).resolve().parents[2]
ARCHIVE = os.environ.get("LAB01_ARCHIVE")
CLIENT = "main_series/executor/client.py"
PAIRS = "results/main_51331828409/pairs.csv"


def start(program: Path, *args) -> tuple:
    done = subprocess.run([sys.executable, "-B", str(program), *args], capture_output=True, check=False)
    return done.returncode, done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")


def run(root: Path, *args) -> tuple:
    return start(root / "check_lab01.py", *args)


class Right(unittest.TestCase):
    def test_everything_without_the_archive(self):
        for what, least in (("files", 3), ("early", 6), ("pairs", 8), ("indicators", 9)):
            with self.subTest(what):
                code, out = run(LAB, what)
                self.assertEqual(code, 0, out)
                self.assertNotIn("РАСХОЖДЕНИЕ", out)
                self.assertGreaterEqual(out.count("ОК   "), least, out)

    @unittest.skipUnless(ARCHIVE, "архив не указан: задайте путь к evidence.zip в переменной LAB01_ARCHIVE")
    def test_main_series_from_the_archive(self):
        code, out = run(LAB, "archive", "--archive", ARCHIVE)
        self.assertEqual(code, 0, out)
        self.assertEqual(out.count("ОК   "), 11, out)

    @unittest.skipUnless(ARCHIVE, "архив не указан: задайте путь к evidence.zip в переменной LAB01_ARCHIVE")
    def test_conditions_check_the_journals_again(self):
        """Репетиция из архива: верная проходит, изменённый после verify журнал замечен."""
        conditions = LAB / "main_series" / "analysis" / "conditions.py"
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(ARCHIVE) as packed:
                packed.extractall(tmp, [name for name in packed.namelist() if name.startswith("rehearsal/")])
            series = Path(tmp) / "rehearsal"
            code, out = start(conditions, "--series-dir", str(series))
            self.assertEqual((code, "проверка целостности: pass" in out), (0, True), out)
            journal = next(path for path in sorted(series.rglob("*.jsonl")) if path.stat().st_size and path.name.startswith("probe"))
            lines = journal.read_bytes().splitlines(keepends=True)
            lines[-1] = json.dumps(dict(json.loads(lines[-1]), changed=True)).encode("utf-8") + b"\n"
            journal.write_bytes(b"".join(lines))
            code, out = start(conditions, "--series-dir", str(series))
            self.assertEqual((code, "проверка целостности: fail" in out), (1, True), out)


class Changed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.copy = Path(self.tmp.name) / "lab"
        shutil.copytree(LAB, self.copy, ignore=shutil.ignore_patterns("__pycache__"))

    def replace(self, name: str, old: bytes, new: bytes) -> None:
        path = self.copy / name
        data = path.read_bytes()
        self.assertIn(old, data)
        path.write_bytes(data.replace(old, new, 1))

    def expect(self, what: str, words: str, *args) -> None:
        code, out = run(self.copy, what, *args)
        self.assertEqual(code, 1, out)
        self.assertRegex(out, "РАСХОЖДЕНИЕ .*" + words)

    def test_changed_program_of_the_main_series(self):
        self.replace(CLIENT, b"deadline", b"deadlime")
        self.expect("files", "совпали 10 из 11")

    def test_changed_line_ends_are_named(self):
        data = (self.copy / CLIENT).read_bytes()
        (self.copy / CLIENT).write_bytes(data.replace(b"\n", b"\r\n"))
        self.expect("files", r"другие концы строк \['main_series/executor/client\.py'\]")

    def test_missing_file(self):
        (self.copy / PAIRS).unlink()
        self.expect("files", r"нет \['results/main_51331828409/pairs\.csv'\]")

    def test_empty_list_of_sums(self):
        (self.copy / "SHA256SUMS.txt").write_bytes(b"")
        self.expect("files", "не перечислены")

    def test_missing_program_does_not_hide_the_other_checks(self):
        (self.copy / "services" / "gateway" / "app.py").unlink()
        (self.copy / "results" / "run_manifest.csv").unlink()
        code, out = run(self.copy, "all")
        self.assertEqual(code, 1, out)
        self.assertIn("совпали 10 из 11", out)
        self.assertIn("C = 1139 из 1200", out)
        self.assertIn("Итог: ", out)

    def test_changed_pilot_journal(self):
        name = self.copy / "results" / "agent_adaptive.csv"
        lines = name.read_bytes().split(b"\n")
        number = next(i for i in range(len(lines) - 1, 0, -1) if lines[i].count(b",") and lines[i].split(b",")[3] == b"1")
        cells = lines[number].split(b",")
        cells[3] = b"0"
        lines[number] = b",".join(cells)
        name.write_bytes(b"\n".join(lines))
        self.expect("early", "пилот")

    def test_one_served_moment_more_in_a_pair(self):
        rows = (self.copy / PAIRS).read_bytes().split(b"\n")
        cells = rows[1].split(b",")
        self.assertEqual((cells[1], cells[4]), (b"cached_ip", b"0"))
        cells[4] = b"1"
        rows[1] = b",".join(cells)
        (self.copy / PAIRS).write_bytes(b"\n".join(rows))
        self.expect("pairs", "D при cached_ip")

    def test_changed_answer_in_an_early_journal(self):
        name = sorted((self.copy / "results").glob("legit_*-legit-01.csv"))[-1]
        lines = name.read_bytes().split(b"\n")
        cells = lines[-2].split(b",")
        self.assertEqual(cells[3], b"1")
        cells[3] = b"0"
        lines[-2] = b",".join(cells)
        name.write_bytes(b"\n".join(lines))
        self.expect("early", "summary_runs.csv")

    def test_changed_number_of_the_article(self):
        self.replace("results/indicators.json", b'"0.9492"', b'"0.9493"')
        self.expect("indicators", "в статье 0.9493, в результате 0.9492")

    def test_no_archive_file_and_wrong_archive_file(self):
        self.expect("archive", "нет", "--archive", str(self.copy / "no.zip"))
        self.expect("archive", "архив", "--archive", str(self.copy / PAIRS))


if __name__ == "__main__":
    unittest.main()
