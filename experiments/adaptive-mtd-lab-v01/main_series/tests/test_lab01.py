"""Проверка самой программы check_lab01.py: на верной копии расхождений нет, подменённые данные она замечает."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[2]
ARCHIVE = os.environ.get("LAB01_ARCHIVE")
CLIENT = "main_series/executor/client.py"
PAIRS = "results/main_51331828409/pairs.csv"


def run(root: Path, *args) -> tuple:
    done = subprocess.run([sys.executable, "-B", str(root / "check_lab01.py"), *args], capture_output=True, check=False)
    return done.returncode, done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")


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
