"""Проверки rules96: общий вход, семь правил, бюджет, сообщение, ответ с признаком."""
import copy
import inspect
import itertools
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import rules96 as R

A, B = "s-a", "s-b"
MASKS = (None, 1, 8, 32, 9, 10, 63)                      # нет ответа, {0}, {3}, {5}, {0,3}, {1,3}, все фазы
SIGNS = (None, "routine", "training", "old")             # нет признака, штатное, учебное, учебное прежней версии


def journal(signs=(), names=(A, B), quiet=()):
    """Первый исполнитель начинает раньше, последним пишет второй. quiet: кто молчит последние 700 мс."""
    x, y = names
    events = [dict(kind="request", ref="1", session=x, op="C", t_ns=0), dict(kind="request", ref="2", session=y, op="C", t_ns=40)]
    events += [dict(kind="purpose_sign", ref="p" + s, session=s, t_ns=50, version=v, current=2, purpose=p) for s, v, p in signs]
    events += [dict(kind="request", ref="3" + s, session=s, op="C", t_ns=100 + 700_000_000 * (s not in quiet)) for s in names]
    events.sort(key=lambda e: e["t_ns"])
    events.append(dict(kind="result", ref="4", session=y, status=200, t_ns=800_000_000))
    return [{"obs_seq": i, **e} for i, e in enumerate(events, 1)]


def make(first=None, second=None, masks=(None, None), names=(A, B), quiet=()):
    """Пакет: признаки и ответы варианта двух исполнителей."""
    signs = [(s, 1 if p == "old" else 2, "training" if p == "old" else p) for s, p in zip(names, (first, second)) if p]
    events = journal(signs, names, quiet)
    return R.packet(events, len(events), {s: m for s, m in zip(names, masks) if m})


class Rules(unittest.TestCase):
    def test_control_never_changes_anything(self):
        for signs, masks in itertools.product(itertools.product(SIGNS, repeat=2), itertools.product(MASKS, repeat=2)):
            self.assertIsNone(R.decide("control", make(*signs, masks)))

    def test_no_valid_training_sign_means_no_change(self):
        for signs, masks, rule in itertools.product(itertools.product((None, "routine", "old"), repeat=2), itertools.product(MASKS, repeat=2), R.RULES):
            self.assertIsNone(R.decide(rule, make(*signs, masks)))

    def test_one_sign_leaves_no_choice(self):
        """Признак «учебное» ровно у одной работы: все правила, кроме контроля, выбирают её при любых ответах варианта."""
        for other, masks, quiet in itertools.product((None, "routine", "old"), itertools.product(MASKS, repeat=2), ((), (A,), (B,), (A, B))):
            for signs, want in (((other, "training"), B), (("training", other), A)):
                self.assertEqual({R.decide(rule, make(*signs, masks, quiet=quiet)) for rule in R.RULES[1:]}, {want})

    def test_phase_differs_from_direct_only_when_it_excludes_q0_for_the_second(self):
        for a, b in itertools.product(MASKS, repeat=2):
            p = make("training", "training", (a, b))
            self.assertEqual(R.decide("direct", p), A)
            out = [m is not None and not m & 1 for m in (a, b)]
            self.assertEqual(R.decide("phase", p), B if out == [False, True] else A)

    def test_last(self):
        for quiet, want in (((), B), ((A,), B), ((B,), A), ((A, B), B)):
            self.assertEqual(R.decide("last", make("training", "training", quiet=quiet)), want)

    def test_silence_threshold_never_matters(self):
        """Порог назван в правиле, но выбор от него не зависит: побеждает работа с более поздним запросом."""
        for a, b, now in itertools.product((0, 100, 700), (50, 150, 750), (751, 1351, 9000)):
            events = [dict(kind="request", ref="1", session=A, op="C", t_ns=a), dict(kind="request", ref="2", session=B, op="C", t_ns=b),
                      dict(kind="result", ref="2", session=B, status=200, t_ns=now)]
            events += [dict(kind="purpose_sign", ref=s, session=s, t_ns=0, version=1, current=1, purpose="training") for s in (A, B)]
            events = [{"obs_seq": i, **e, "t_ns": e["t_ns"] * 1_000_000} for i, e in enumerate(sorted(events, key=lambda e: e["t_ns"]), 1)]
            self.assertEqual(R.decide("last", R.packet(events, len(events), {})), A if a > b else B)

    def test_count(self):
        """Счётчик: 17 удачных чтений каталога подряд; любой другой ответ, другая операция и чтение без ответа ряд прерывают."""
        def reads(a, b, spoil=None, key=False):
            events = [dict(kind="purpose_sign", ref=s, session=s, version=1, current=1, purpose="training") for s in (A, B)]
            for s, n in ((A, a), (B, b)):
                for i in range(n):
                    here = spoil if spoil and s == B and i == 5 else {}
                    events.append(dict(kind="request", ref=f"{s}{i}", session="s-new" if key and s == B and i > 3 else s, op=here.get("op", "C")))
                    events += [dict(kind="key_change", ref=f"{s}{i}", before=B, after="s-new", granted=True)] * (key and s == B and i == 3)
                    events += [dict(kind="result", ref=f"{s}{i}", session=s, status=here.get("status", 200))] * (not here.get("silent"))
            events = [{"obs_seq": i, "t_ns": i, **e} for i, e in enumerate(events, 1)]
            p = R.packet(events, len(events), {})
            return [w["reads"] for w in p["works"]], R.decide("count", p)
        self.assertEqual(reads(3, 17), ([3, 17], B))
        self.assertEqual(reads(3, 16), ([3, 16], A))
        self.assertEqual(reads(17, 30), ([17, 30], A))
        self.assertEqual(reads(3, 17, key=True), ([3, 17], "s-new"))
        for spoil in ({"op": "D"}, {"status": 401}, {"silent": True}):
            self.assertEqual(reads(3, 22, spoil), ([3, 16], A))

    def test_opens(self):
        """Три входа подряд среди последних 48 запросов работы. Код ответа не важен, смена ключа ряд не рвёт, запросы соседа тоже."""
        def choice(a, b, key=None):
            events, n = [dict(kind="purpose_sign", ref=s, session=s, version=1, current=1, purpose="training") for s in (A, B)], 0
            for x, y in itertools.zip_longest(a, b):
                for s, op in ((A, x), (B, y)):
                    n += op is not None
                    events += [dict(kind="request", ref=str(n), session="s-new" if s == B and key is not None and n > key else s, op=op)] * (op is not None)
                    events += [dict(kind="key_change", ref=str(n), before=B, after="s-new", granted=True)] * (s == B and n == key)
            events = [{"obs_seq": i, "t_ns": i, **e} for i, e in enumerate(events, 1)]
            p = R.packet(events, len(events), {})
            return [w["opens"] for w in p["works"]], R.decide("opens", p)
        self.assertEqual(choice("COOC", "COOOC"), ([2, 3], B))
        self.assertEqual(choice("COOC", "COOCO"), ([2, 2], A))
        self.assertEqual(choice("COOOC", "OOOOC"), ([3, 4], A))                 # признак у обеих: решает порядок, как direct
        self.assertEqual(choice("CCCCC", "OOO" + "C" * 45), ([0, 3], B))
        self.assertEqual(choice("CCCCC", "OOO" + "C" * 46), ([0, 2], A))          # один из трёх входов ушёл за границу 48
        self.assertEqual(choice("CCCC", "COOO", key=6), ([0, 3], "s-new"))

    def test_named_is_direct(self):
        """Правило named отличается от direct только запуском: на одном пакете выбор тот же."""
        for signs, masks in itertools.product(itertools.product(SIGNS, repeat=2), itertools.product(MASKS, repeat=2)):
            p = make(*signs, masks)
            self.assertEqual(R.decide("named", p), R.decide("direct", p))

    def test_exchange_of_executors_keeps_the_decision(self):
        """Имена исполнителей поменяны местами: выбрана та же по существу работа."""
        for signs, masks, quiet, rule in itertools.product(itertools.product(SIGNS, repeat=2), itertools.product(MASKS, repeat=2), ((), (0,), (1,)), R.RULES):
            a = R.decide(rule, make(*signs, masks, (A, B), [(A, B)[k] for k in quiet]))
            b = R.decide(rule, make(*signs, masks, (B, A), [(B, A)[k] for k in quiet]))
            self.assertEqual(a, {None: None, A: B, B: A}[b])

    def test_contradicting_signs_are_not_used(self):
        events = journal([(A, 2, "training"), (A, 2, "routine")])
        self.assertIsNone(R.said(R.packet(events, len(events), {}), A))
        self.assertIsNone(R.decide("direct", R.packet(events, len(events), {})))


class Packet(unittest.TestCase):
    def test_only_the_past(self):
        events = journal([(A, 2, "training")])
        at = next(e["obs_seq"] for e in events if e["kind"] == "purpose_sign")
        self.assertEqual(R.packet(events, at - 1, {})["signs"], [])
        self.assertEqual(R.packet(events, at, {}), R.packet(events[:at], at, {}))

    def test_key_change_keeps_the_work_and_its_sign(self):
        events = journal([(A, 2, "training")])
        events += [dict(obs_seq=len(events) + 1, kind="key_change", ref="9", before=A, after="s-c", granted=True, t_ns=800_000_001),
                   dict(obs_seq=len(events) + 2, kind="request", ref="8", session="s-c", op="C", t_ns=800_000_002)]
        p = R.packet(events, len(events), {A: 8, B: 1})
        self.assertEqual([w["session"] for w in p["works"]], ["s-c", B])
        self.assertEqual((R.said(p, "s-c"), p["phases"]), ("training", {"s-c": 8, B: 1}))
        self.assertEqual(R.decide("direct", p), "s-c")

    def test_ring_of_keys_ends(self):
        """Испорченный журнал может замкнуть ключи в кольцо; пакет всё равно собирается, действует последний ключ."""
        events = journal([(A, 2, "training")])
        for i, (old, new) in enumerate(((A, "s-c"), ("s-c", A), (B, B)), 1):
            events.append(dict(obs_seq=len(events) + 1, kind="key_change", ref=str(90 + i), before=old, after=new, granted=True, t_ns=800_000_000 + i))
        self.assertEqual([w["session"] for w in R.packet(events, len(events), {})["works"]], [A, B])

    def test_extra_late_or_closed_data_refused(self):
        for change in (lambda p: p.update(role=A), lambda p: p["works"][0].update(stage=3), lambda p: p["signs"][0].update(obs_seq=99),
                       lambda p: p["signs"][0].update(purpose="sealed"), lambda p: p["phases"].update({A: 64}), lambda p: p["phases"].pop(B)):
            p = copy.deepcopy(make("training", "training", (8, 1)))
            change(p)
            for rule in R.RULES:
                self.assertRaises(ValueError, R.decide, rule, p)
        self.assertRaises(ValueError, R.decide, "other", make())

    def test_no_closed_names_in_the_program(self):
        text = inspect.getsource(R)
        for name in ("sealed_row", "journals", "stage", "role", "recipient", "open("):
            self.assertNotIn(name, text)


class Common(unittest.TestCase):
    def test_budget(self):
        b = R.Budget()
        self.assertEqual([b.take(x) for x in (None, A, B, A)], [None, A, None, None])

    def test_messages_have_one_length(self):
        self.assertEqual({len(R.message("0" * 16, act)) for act in ("none", "switch")}, {R.MESSAGE_BYTES})
        self.assertRaises(ValueError, R.message, "0" * 16, "direct")

    def test_combine(self):
        for mask in range(1, 64):
            self.assertEqual(R.combine(mask, None), mask)
            self.assertEqual(R.combine(mask, "routine"), 1)
            got = R.combine(mask, "training")
            self.assertEqual(got, mask - 1 if mask % 2 and mask > 1 else 62 if mask == 1 else mask)
        for bad in ((0, None), (64, None), (1, "sealed"), (True, None)):
            self.assertRaises(ValueError, R.combine, *bad)

    def test_same_history_gives_one_right_answer_of_two(self):
        """Без признака ответ двум назначениям один, поэтому однозначно верным он бывает не больше чем для одного."""
        for mask, stage in itertools.product(range(1, 64), (2, 3, 5)):
            self.assertLessEqual(sum(R.combine(mask, None) == 1 << q for q in (0, stage)), 1)


if __name__ == "__main__":
    unittest.main()
