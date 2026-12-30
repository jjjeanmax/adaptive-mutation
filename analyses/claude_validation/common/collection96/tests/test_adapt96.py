"""Проверки adapt96 на модели-заглушке: порядок подачи, потери, смена ключа, новая работа. Опубликованные модули не нужны."""
import hashlib
import json
import sys
import tempfile
import unittest
from collections import namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import adapt96 as A
import closure96
import plan96
import record96
import views96
from script96 import timeline


class Types:
    Call = namedtuple("Call", "token before method service kind")
    Result = namedtuple("Result", "token after status joined")
    Seen = namedtuple("Seen", "token after stamp")
    Note = namedtuple("Note", "token before after returned received ok")
    Grant = namedtuple("Grant", "token before service after granted")


class Model:
    made = []

    def __init__(self):
        self.disabled, self.log = False, []
        Model.made.append(self)

    def issue(self, event, *, subtype=None):
        self.log.append(("issue", event, subtype))
        return 8

    def finish(self, token, *, authorizations=None, ordinary=None):
        self.log.append(("finish", token, authorizations, ordinary))
        return authorizations != () and (ordinary is None or ordinary[0].after == self.log[-2][1][1].before)


def ask(t, ref, op="C", key="k0"):
    return dict(t_ns=t, kind="request", ref=ref, session=key, service="v", op=op, method="POST" if op in "OHJ" else "GET")


def res(t, ref, after="k0"):
    return dict(t_ns=t, kind="result", ref=ref, session="k0", service="v", status=200, size=73, joined=False, after=after)


def note(t, ref, after="k0"):
    return dict(t_ns=t, kind="receipt", ref=ref, before="k0", after=after, service="v", ok=True, returned_ns=t - 1)


def key(t, ref, after="k1", granted=True):
    return dict(t_ns=t, kind="key_change", ref=ref, before="k0", after=after, service="v", granted=granted)


def start(t, since):
    return dict(t_ns=t, kind="work_start", ref="m", session="k0", work="w", since_ns=since)


class Adapter(unittest.TestCase):
    def setUp(self):
        Model.made = []

    def run_(self, events, **more):
        view = {"sessions": ["k0", "z0"], "events": [{"obs_seq": i, **e} for i, e in enumerate(events, 1)]}
        return A.run(view, Types, Model, **more)

    def test_result_never_precedes_the_answer(self):
        self.run_([ask(10, "a"), res(11, "a"), note(12, "a"), ask(20, "b")])
        self.assertEqual([x[0] for x in Model.made[0].log], ["issue", "finish", "issue"])
        self.assertEqual(Model.made[0].log[2][1][2], (Types.Seen("a", "k0", 12),))
        self.assertEqual(Model.made[0].log[1][3][0], Types.Result("a", "k0", 200, False))

    def test_receipt_before_the_result_is_kept(self):
        self.run_([ask(10, "a"), note(11, "a"), res(12, "a"), ask(20, "b")])
        self.assertEqual(Model.made[0].log[2][1][2], (Types.Seen("a", "k0", 11),))

    def test_receipt_with_equal_time_waits(self):
        _, count = self.run_([ask(10, "a"), res(11, "a"), note(20, "a"), ask(20, "b"), res(21, "b"), ask(30, "c")])
        self.assertEqual([len(x[1][2]) for x in Model.made[0].log if x[0] == "issue"], [0, 0, 1])
        self.assertEqual(count["квитанций отложено из-за равного времени"], 1)

    def test_key_after_the_result_is_taken_from_the_result(self):
        """after не равен ключу запроса: обычный ответ сменил ключ, вариант такой результат не принимает."""
        got, count = self.run_([ask(10, "a"), res(11, "a", "k7"), ask(20, "b")])
        self.assertEqual(Model.made[0].log[1][3][0].after, "k7")
        self.assertEqual((got["b"], count["линий закрыто: результат не принят"]), (A.ALL, 1))

    def test_login_is_confirmed_only_by_key_change(self):
        for order in ([key(11, "a"), res(12, "a", "k1")], [res(11, "a", "k1"), key(12, "a")]):
            Model.made = []
            got, count = self.run_([ask(10, "a", "O"), *order, note(13, "a", "k1"), ask(20, "b", key="k1"), ask(21, "c", key="k9")])
            self.assertEqual((got["b"], got["c"]), (8, A.ALL))
            self.assertEqual([x[0] for x in Model.made[0].log], ["issue", "finish", "issue"])
            self.assertEqual(count["линий закрыто: ключ неизвестного происхождения"], 1)
        got, _ = self.run_([ask(10, "a", "O"), res(11, "a", "k1"), ask(20, "b", key="k1")])      # факт о входе потерян
        self.assertEqual(got["b"], A.ALL)

    def test_failed_login(self):
        got, _ = self.run_([ask(10, "a", "O"), key(11, "a", "k0", False), res(12, "a"), ask(20, "b")])
        self.assertEqual(got["b"], 8)
        got, count = self.run_([ask(10, "a", "O"), res(12, "a"), ask(20, "b")])
        self.assertEqual((got["b"], count["конец без сведений"]), (A.ALL, 1))

    def test_lost_result(self):
        got, count = self.run_([ask(10, "a"), ask(20, "b")])
        self.assertEqual((got["b"], Model.made[0].log[1][3][0].status, count["конец без сведений"]), (8, None, 1))

    def test_registration(self):
        base = lambda *message: sorted([ask(10, "a"), res(11, "a"), ask(20, "b"), res(21, "b"), ask(30, "c"), *message], key=lambda e: e["t_ns"])
        got, count = self.run_(base(start(15, 15)), work="strict")
        self.assertEqual((len(Model.made), got, count["начата новая работа"]), (2, dict.fromkeys("abc", 8), 1))
        self.assertEqual([x[1][1].token for x in Model.made[1].log if x[0] == "issue"], ["b", "c"])
        got, count = self.run_(base(start(25, 15)), work="strict")
        self.assertEqual((got, count["регистрация опоздала"]), ({"a": 8, "b": 8, "c": A.ALL}, 1))
        self.assertEqual(self.run_(base(start(15, 15)))[0], dict.fromkeys("abc", 8))
        self.assertEqual(self.run_(base({**start(15, 15), "kind": "work_continue"}), work="strict")[0], dict.fromkeys("abc", 8))
        self.assertRaises(ValueError, self.run_, [], work="other")

    def test_registration_on_a_former_key(self):
        """Вход сменил ключ, реестр назвал прежний: новая работа начинается у того же исполнителя. О чужом ключе сказано в счёте."""
        base = [ask(10, "a", "O"), key(11, "a"), res(12, "a", "k1"), {**start(15, 15), "session": "k0"}, ask(20, "b", key="k1")]
        got, count = self.run_(base, work="strict")
        self.assertEqual((len(Model.made), got, count), (2, {"a": 8, "b": 8}, {"начата новая работа": 1}))
        self.assertEqual([x[1][1].token for x in Model.made[1].log if x[0] == "issue"], ["b"])
        _, count = self.run_(base[:3] + [{**base[3], "session": "k9"}] + base[4:], work="strict")
        self.assertEqual(count, {"сообщение о неизвестной работе": 1})

    def test_command_needs_records_and_their_numbers(self):
        """Пустая папка и лишнее или недостающее число потерь: прогнозов нет, папка для них не создана."""
        load, schema = closure96.load, A.Schema
        closure96.load, A.Schema = (lambda *a: {"V": Model}), (lambda *a: Types)
        try:
            with tempfile.TemporaryDirectory() as d:
                place = Path(d)
                (place / "places.json").write_text("{}")
                (place / "open" / "a").mkdir(parents=True)
                run = lambda seeds: ((place / "seeds.json").write_text(json.dumps(seeds)), A.main([d, str(place / "places.json"), str(place / "open"), str(place / "seeds.json"), str(place / "out")]))
                self.assertRaises(SystemExit, run, {})
                opened, sealed = plan96.build(hashlib.sha256(b"test-adapt96").hexdigest())
                r, s = opened["rows"][0], sealed["rows"][0]
                o, _ = record96.simulate(r, s, timeline(r, s), 6)
                (place / "open" / "a" / "open.json").write_text(json.dumps(o))
                for seeds in ({}, {o["record"]: s["seeds"]["loss"], "b": s["seeds"]["loss"]}):
                    self.assertRaises(SystemExit, run, seeds)
                self.assertFalse((place / "out").exists())
                run({o["record"]: s["seeds"]["loss"]})
                self.assertEqual(list(json.loads((place / "out" / "V.json").read_text())), [o["record"]])
        finally:
            closure96.load, A.Schema = load, schema

    def test_purpose_never_reaches_the_model(self):
        base = [ask(10, "a"), res(11, "a"), ask(20, "b")]
        sign = dict(t_ns=15, kind="purpose_sign", ref="p", session="k0", version=2, current=2, purpose="training")
        self.run_(base)
        self.run_(base[:2] + [sign] + base[2:])
        self.assertEqual(Model.made[0].log, Model.made[1].log)

    def test_unknown_kind_refused(self):
        self.assertRaises(ValueError, self.run_, [dict(t_ns=1, kind="decision", ref="d")])


class WholeRecord(unittest.TestCase):
    def test_every_request_gets_one_answer(self):
        opened, sealed = plan96.build(hashlib.sha256(b"test-adapt96").hexdigest())
        done = set()
        for r, s in zip(opened["rows"], sealed["rows"]):
            what = r["part"], r["cell"].get("kind"), len(s["work"]) if r["part"] == 2 else 0
            if what in done:
                continue
            done.add(what)
            o, c = record96.simulate(r, s, timeline(r, s), 6)
            name = {1: "full", 2: "timely", 3: "none", 4: "full"}[r["part"]]
            for work in ("ignore", "strict"):
                Model.made = []
                got, count = A.run(views96.build(o, None, name), Types, Model, work=work)
                self.assertEqual(list(got), [e["ref"] for e in o["events"] if e["kind"] == "request"])
                self.assertEqual({k: n for k, n in count.items() if k not in ("начата новая работа",)}, {})
                self.assertEqual(len(Model.made), 2 + count["начата новая работа"])
                self.assertEqual(set(got.values()), {8})


if __name__ == "__main__":
    unittest.main()
