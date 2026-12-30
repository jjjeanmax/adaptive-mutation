"""Разбор решений и исходов пилота 76: сохранённые числа воспроизводятся, а таблица в тексте построена из них."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "decisions76"
sys.path.insert(0, str(ROOT))
import decisions76  # noqa: E402


class Decisions76(unittest.TestCase):
    def setUp(self):
        self.r = decisions76.result()

    def test_saved_numbers(self):
        self.assertEqual(json.loads((ROOT / "decisions76.json").read_text(encoding="utf-8")), self.r)
        self.assertIn(decisions76.tables(self.r), (ROOT / "DECISIONS76.md").read_text(encoding="utf-8"))

    def test_statements_of_the_text(self):
        total = lambda stage, pair, key: sum(c["среди разных"][key] for c in self.r[stage][pair].values())
        differ = lambda stage, pair: sum(c["действия разные"] for c in self.r[stage][pair].values())
        self.assertEqual((differ("этап 1", "П-Д"), total("этап 1", "П-Д", "B"), total("этап 1", "П-Д", "повтор A")), (24, 0, 24))
        self.assertEqual((differ("этап 2", "П-Ф"), total("этап 2", "П-Ф", "B"), total("этап 2", "П-Ф", "повтор A")), (24, 12, 24))
        self.assertEqual(differ("этап 2", "К-Ф"), 0)
        for stage in self.r.values():
            for cells in stage.values():
                for c in cells.values():
                    self.assertEqual(sum(c["среди одинаковых"].values()), 0)
        blocks = [b for t in (*decisions76.stage1().values(), *decisions76.stage2().values()) for b in t.values()]
        self.assertEqual((len(blocks), sum(b["delivered"]["A"] for b in blocks)), (288, 288))


if __name__ == "__main__":
    unittest.main()
