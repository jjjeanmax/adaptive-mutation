"""Счёт по ответам на плановых отметках. Настоящие варианты здесь не нужны: ответы подставлены."""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import closure96
import predict96 as p
from plan96 import build
from script96 import timeline


def answers(opened, sealed, rule):
    """rule(этап) -> маска; одна и та же у всех вариантов."""
    out = {}
    for r, s in zip(opened["rows"], sealed["rows"]):
        if not r["reserve"]:
            out[str(r["row"])] = lanes = {}
            for name, (requests, _) in p.lanes(r, s, timeline(r, s)).items():
                stage = lambda q: q.get("stage", 0) if q.get("stage") != "sealed" else next(w["target_stage"] for w in s["work"] if w["slot"] == int(name[0]))
                lanes[name] = dict.fromkeys(p.VARIANTS, bytes(rule(stage(q)) for q in requests).hex())
    return out


def cells(table, line=2):
    return [x.strip() for x in table.splitlines()[line].strip("|").split("|")]


class Predict(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = build("9" * 32)

    def rows(self, table, first=1):
        """Имя строки -> остальные ячейки."""
        return {tuple(cells(table, k)[:first]): cells(table, k)[first:] for k in range(2, len(table.splitlines()))}

    def test_right_answers_everywhere(self):
        """Ответ всегда {верная фаза}: фаза выбирает учебную всегда, прямое правило и последняя активность ровно в одной половине из двух."""
        t = p.report(*self.plan, answers(*self.plan, lambda q: 1 << q))
        self.assertEqual(cells(t["norm"])[1], "216 из 216")
        self.assertEqual(cells(t["pairs"])[1:4], ["0", "0", "216"])
        self.assertEqual(cells(t["reach"])[3:], ["все", "0 из 96", "96 из 96", "96 из 96"])
        self.assertEqual([cells(t["kinds"], k)[4:8] for k in (2, 3, 4)], [["256 из 256", "0", "64 из 64", "56 из 64"]] * 3)
        same = ["все", "16 из 16", "16 из 16", "32 из 32", "0 из 32", *["16 из 32"] * 4, "32 из 32", "32 из 32"]        # истории равны: простое правило верно в половине случаев
        self.assertEqual(self.rows(t["rules"]), {("mixed",): ["все", "32 из 32", "0 из 32", "64 из 64", "0 из 64", *["32 из 64"] * 2, *["64 из 64"] * 4], ("drill",): same, ("usual",): same})
        effect = self.rows(t["effect"], 2)
        self.assertEqual({k[1]: v[1:] for k, v in effect.items() if k[0] == "mixed"}, {"control": ["64", "0"], "direct": ["32", "32"], "phase": ["0", "0"], "opens": ["0", "0"]})      # last и count не исполняются
        for case in ("drill", "usual"):
            self.assertEqual({k: effect[case, k][1:] for k in ("control", "direct", "named")}, {"control": ["32", "0"], "direct": ["16", "16"], "named": ["0", "0"]})
        gain = self.rows(t["gain"], 2)
        self.assertEqual({k[1] for k in gain if k[0] == "mixed"}, {f"phase - {x}" for x in p.decide96.OTHERS})
        self.assertEqual((gain["mixed", "phase - control"][:2], gain["mixed", "phase - direct"][:2], gain["mixed", "phase - opens"], gain["drill, usual", "named - control"][:2], gain["drill, usual", "direct - control"]),
                         (["-1,000", "32"], ["-1,000", "32"], ["+0,000", "0", "1,000"], ["-1,000", "32"], ["+0,000", "0", "1,000"]))
        e = list(self.rows(t["expected"]).values())
        self.assertEqual([x[0] for x in e[:5]], ["0 из 192", "8448 из 10560", "1408 из 1760", "4224 из 4224", "704 из 704"])      # 4/5: из пяти правил верный ответ различает половины только у phase
        self.assertEqual([x[0].startswith("0 из ") for x in e[5:9]], [True, True, False, True])      # первый запрос адреса: у учебной q1 и есть верный ответ
        self.assertEqual(e[7][0].split(" из ")[0], e[7][0].split(" из ")[1])

    def test_all_phases_everywhere(self):
        """Ответ всегда «все фазы»: phase совпадает с direct, поэтому выигрыша нет ни в одном случае."""
        t = p.report(*self.plan, answers(*self.plan, lambda q: 63))
        self.assertEqual(cells(t["norm"])[1:], ["0 из 216"] + ["0 из 108"] * 2 + ["0 из 216"] + ["0 из 24"] * 3)
        self.assertEqual(cells(t["kinds"])[4:8], ["0 из 256", "0", "0 из 64", "0 из 64"])
        self.assertEqual(self.rows(t["rules"])["mixed",][1:5], ["0 из 32", "32 из 32", "0 из 64", "0 из 64"])
        gain = self.rows(t["gain"], 2)
        self.assertEqual((gain["mixed", "phase - direct"], gain["mixed", "phase - opens"][:2], gain["drill, usual", "phase - direct"]), (["+0,000", "0", "1,000"], ["+1,000", "32"], ["+0,000", "0", "1,000"]))
        e = [x[0].split(" из ") for x in self.rows(t["expected"]).values()]
        self.assertEqual([" из ".join(x) for x in e[:5]], ["192 из 192", "10560 из 10560", "1760 из 1760", "4224 из 4224", "704 из 704"])
        self.assertEqual([(a == b, a == "0") for a, b in e[5:10]], [(True, False)] * 2 + [(False, True)] * 2 + [(True, False)])

    def test_direct_signs(self):
        """В mixed учебная программа делает десять входов подряд и больше, обычная не больше двух. При равных историях признака нет ни у одной половины."""
        t = self.rows(p.signs(2)["signs"], 3)
        low, high = map(int, t["mixed", "входов подряд среди последних 48", "0 %"][0].split("-"))
        self.assertTrue(p.rules96.OPENS < 10 <= low <= high <= 16)
        self.assertLessEqual(int(t["mixed", "входов подряд среди последних 48", "0 %"][1].split("-")[1]), 2)
        self.assertEqual(t["mixed", "входов подряд среди последних 48", "0 %"][2], "128 из 128")
        self.assertEqual({k[0]: v[2] for k, v in t.items() if k[0] != "mixed"}, {"drill": "0 из 64", "usual": "0 из 64"})
        self.assertEqual({k[2] for k in t if k[0] == "mixed"}, {"0 %", "2 %", "10 %", "25 %"})

    def test_what_was_before(self):
        """Отказ C-, D и X: сразу перед запросом, раньше в том же цикле, только до последнего удачного входа, не было. Отказ на входе циклом не считается."""
        r = p.steps("COCDCO-C-GOCX")
        self.assertEqual([p.ODD.index(p.odd_before(r, i)) for i in range(len(r))], [3, 3, 3, 3, 0, 1, 1, 0, 1, 2, 2])
        t = p.report(*self.plan, answers(*self.plan, lambda q: 2))["after"].splitlines()                    # q0 исключена на каждом запросе штатной работы
        cells = [x.split(" из ") for x in t[2].strip("| ").split(" | ")[1:]]
        self.assertTrue(len(t) == 3 and all(a == b for a, b in cells) and all(int(a) for a, _ in cells))

    def test_reserve_rows_do_not_enter_the_tables(self):
        opened = self.plan[0]
        got = {str(r["row"]): r["row"] for r in opened["rows"]}
        self.assertEqual(set(p.main_rows(opened, got)), {str(r["row"]) for r in opened["rows"] if not r["reserve"]})

    def test_golden_set(self):
        t = json.loads((HERE / "golden96.json").read_text(encoding="utf-8"))
        self.assertEqual(list(t), list(p.GOLDEN))
        self.assertEqual(p.alike(t), [])
        for name, by in t.items():
            self.assertEqual(list(by), list(p.VARIANTS))
            self.assertEqual({len(x.split()) for x in by.values()}, {len(p.GOLDEN[name][0])})

    def test_composition(self):
        v = json.loads((HERE / "variants96.json").read_text(encoding="utf-8"))
        self.assertEqual((v["revision"], list(v["variants"])), (closure96.REVISION, list(p.VARIANTS)))
        self.assertEqual([k for k, x in v["variants"].items() if x["status"] == "главный"], list(p.MAIN))
        self.assertEqual({f for x in v["variants"].values() for f in x["files"]}, set(v["files"]))

    def test_steps(self):
        r = p.steps("XC-'OO-", 50, {2: 400})
        self.assertEqual([(x["at_ms"], x["op"], x["expect"]) for x in r], [(1050, "X", 404), (1100, "C", 401), (1500, "O", 200), (1550, "O", 401)])

    def test_insert_needs_a_place(self):
        self.assertEqual(p.insert("a <!-- t -->old<!-- /t --> b", {"t": "new"}), "a <!-- t -->\nnew\n<!-- /t --> b")
        with self.assertRaises(ValueError):
            p.insert("a", {"t": "new"})


if __name__ == "__main__":
    unittest.main()
