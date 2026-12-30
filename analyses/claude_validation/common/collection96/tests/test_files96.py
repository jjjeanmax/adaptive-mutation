"""Файлы папки: без машинных путей, без CR, json не больше 400 КБ, тексты не длиннее 20 000 знаков без таблиц, лишних файлов нет, слова из запрета не встречаются."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATHS = re.compile("claude" + "-checks|" + r"\b[A-Z]:[/\\]+[A-Za-z]+[/\\]")
WORDS = re.compile("|".join(rf"\b{a}{b}\b" for a, b in (("орак", r"ул\w*"), ("плеч", r"\w+"), ("сем", r"ь[яеюёи]\w*"), ("зер", r"н\w+"), ("вет", "о"), ("контр", r"аст\w*"),
                                                        ("компар", r"атор\w*"), ("впер", "вые"), ("дока", r"зан\w*"))), re.I)


class Files(unittest.TestCase):
    def test_every_file(self):
        files = [p for p in ROOT.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
        self.assertGreater(len(files), 20)
        for p in files:
            raw = p.read_bytes()
            text = raw.decode("utf-8")
            self.assertIn(p.suffix, (".py", ".md", ".json"), p.name)
            self.assertNotIn(b"\r", raw, p.name)
            self.assertIsNone(PATHS.search(text), p.name)
            self.assertIsNone(WORDS.search(text), p.name)
            self.assertLessEqual(len(raw), 400_000, p.name)
            prose = [x for x in text.splitlines() if not x.startswith("|")]
            self.assertTrue(p.suffix != ".md" or sum(map(len, prose)) <= 20_000, p.name)


if __name__ == "__main__":
    unittest.main()
