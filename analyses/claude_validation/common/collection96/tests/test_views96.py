"""Проверки views96 на искусственных записях."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True
import plan96
import record96
import rules96
import views96 as V
from script96 import timeline

OPENED, SEALED = plan96.build(hashlib.sha256(b"test-views96").hexdigest())
ROWS = [(r, s) for r, s in zip(OPENED["rows"], SEALED["rows"]) if not r["reserve"]]
CLOSED = {"src_seq", "src_ns", "source", "clock", "stage", "attempt", "role", "seal", "packet"}


def record(want, noise=4):
    r, s = next(x for x in ROWS if want(*x))
    return r, s, *record96.simulate(r, s, timeline(r, s), noise)


P1 = record(lambda r, s: r["part"] == 1 and r["cell"]["stage_s"] == 1.5 and r["cell"]["step_ms"] == 160)
P2 = record(lambda r, s: r["part"] == 2 and any(w.get("new_after_pause") for w in s["work"]))
P3 = [record(lambda r, s, k=k, w=w: r["part"] == 3 and r["cell"]["kind"] == k and s["sign"]["wrong"] is w) for k in plan96.P3_KIND for w in (False, True)]
P4 = record(lambda r, s: r["part"] == 4 and r["rule"] == "phase")


class Views(unittest.TestCase):
    def test_shape(self):
        for (r, s, o, c), names in [(P1, ("full",)), (P2, ("timely", "late", "hidden")), (P4, ("full",))] + [(x, V.VIEWS["assignment"]) for x in P3]:
            for name in names:
                v = V.build(o, V.sealed_signs(c, s), name)
                self.assertEqual(list(v), ["record", "view", "mask", "sessions", "events"])
                self.assertEqual([e["obs_seq"] for e in v["events"]], list(range(1, len(v["events"]) + 1)))
                for e in v["events"]:
                    self.assertFalse(e.keys() & CLOSED)
                    self.assertLessEqual(e.keys() - {"returned_ns"}, {"obs_seq", "t_ns", "kind", "ref", *V.FIELDS[e["kind"]]})
                self.assertNotIn('"sealed"', json.dumps(v))
            self.assertRaises(ValueError, V.build, o, None, "other")
        self.assertRaises(ValueError, V.build, P1[2], None, "timely")
        self.assertRaises(ValueError, V.build, P2[2], None, "none")

    def test_late_equals_hidden_until_the_message(self):
        for (r, s, o, c), empty in [(P2, "hidden")] + [(x, "none") for x in P3]:
            signs = V.sealed_signs(c, s)
            late, none = (V.build(o, signs, name)["events"] for name in ("late", empty))
            at = next(i for i, e in enumerate(late) if e["kind"] in ("work_start", "work_continue", "purpose_sign"))
            self.assertEqual(json.dumps(late[:at]), json.dumps(none[:at]))
            targets = [c["journals"][n] for n in record96.EXECUTORS]
            self.assertGreater(at, len(none) // 2)
            self.assertTrue(all(targets))

    def test_part2_messages(self):
        o = P2[2]
        sent = [e for e in o["events"] if e["source"] == "registry"]
        self.assertEqual(len(sent), 4)
        for name, want in (("timely", sent[:2]), ("late", sent[2:]), ("hidden", [])):
            got = [e for e in V.build(o, None, name)["events"] if e["kind"].startswith("work_")]
            self.assertEqual([e["t_ns"] for e in got], [e["t_ns"] for e in want])
        self.assertEqual(sorted(sum(x["work"] == w for x in sent) for w in {e["work"] for e in sent}), [2, 2])
        self.assertEqual({e["kind"] for e in sent}, {"work_start", "work_continue"})     # о фоновой работе реестр сообщает в те же моменты

    def test_change_of_work_is_not_visible_before_the_message(self):
        """Та же работа и новая работа с теми же фазами: до сообщения реестра журналы совпадают, без сообщений совпадают целиком."""
        def plain(events):
            names = {}
            short = lambda v: names.setdefault(v, len(names)) if isinstance(v, str) and (len(v) == 16 or v[1:2] == "-") else v
            return [{k: short(v) for k, v in e.items() if k not in ("obs_seq", "src_seq")} for e in events]
        blocks, n = {}, 0
        for r, s in ROWS:
            if r["part"] == 2:
                a, b = s["work"][:2]
                blocks.setdefault((r["block"], tuple(a["stages"]), b["stages"][0]), {})[b["new_after_pause"]] = r, s
        for (block, _, _), two in blocks.items():
            if len(two) == 2 and int(block[-3:]) % 4 == 1:
                same, new = (record96.simulate(*two[k], timeline(*two[k]))[0] for k in (False, True))
                self.assertEqual([len(o["sessions"]) for o in (same, new)], [2, 2])
                hidden = [plain(V.build(o, None, "hidden")["events"]) for o in (same, new)]
                self.assertEqual(*hidden)
                at = [next(i for i, e in enumerate(o["events"]) if e["source"] == "registry") for o in (same, new)]
                self.assertEqual(at[0], at[1])
                self.assertEqual(*(plain(o["events"][:at[0]]) for o in (same, new)))
                n += 1
        self.assertGreater(n, 8)

    def test_part3_signs(self):
        """Что узнаёт защитник к решающему запросу о назначении каждой работы."""
        for r, s, o, c in P3:
            signs = V.sealed_signs(c, s)
            for name in V.VIEWS["assignment"]:
                events = V.build(o, signs, name)["events"]
                self.assertEqual(sum(e["kind"] == "purpose_sign" for e in events), 0 if name == "none" else 2)
                for slot, e in enumerate(timeline(r, s)["executors"]):
                    n = next(q["n"] for q in e["requests"] if q["target"])
                    ref = next(y["ref"] for y in c["journals"][record96.EXECUTORS[slot]] if y["event"] == "label" and y["n"] == n)
                    q = next(x for x in events if x["kind"] == "request" and x["ref"] == ref)
                    p = rules96.packet(events, q["obs_seq"] - 1, {})
                    self.assertIn(q["session"], [w["session"] for w in p["works"]])
                    true, other = s["purpose"][slot], s["purpose"][1 - slot]
                    want = {"timely": true, "wrong": other if s["sign"]["wrong"] else true}.get(name)
                    self.assertEqual(rules96.said(p, q["session"]), want, (r["cell"], name))
                if name == "stale":
                    old = {(e["version"], e["current"]) for e in events if e["kind"] == "purpose_sign"}
                    self.assertEqual(old, {(1, 2)})
                    self.assertEqual({e["purpose"] for e in events if e["kind"] == "purpose_sign"}, {"routine", "training"})

    def test_controller_exchange_is_not_shown(self):
        for x in (P4, *P3):
            v = V.build(x[2], V.sealed_signs(x[3], x[1]), "full" if x is P4 else "none")
            self.assertFalse({e["kind"] for e in v["events"]} & {"ask", "decision", "config"})


class Loss(unittest.TestCase):
    def test_masks(self):
        r, s, o, c = P1
        seed, whole = s["seeds"]["loss"], V.build(o, None, "full")["events"]
        for kind, rates in plan96.LOSS.items():
            previous = set()
            for rate in rates:
                mask = {"kind": kind, "rate": rate, "n": 2}
                v = V.build(o, None, "full", mask, seed)
                gone = V.lost(o["events"], mask, seed)
                self.assertEqual(v["mask"], mask)
                self.assertEqual(len(whole) - len(v["events"]), len(gone))
                self.assertTrue(gone and previous <= gone)
                self.assertLessEqual({e["kind"] for e in o["events"] if e["obs_seq"] in gone}, set(V.LOST_KINDS[kind]))
                self.assertEqual([e["obs_seq"] for e in v["events"]], list(range(1, len(v["events"]) + 1)))
                refs = lambda k, events: sum(e["kind"] == k for e in events)
                self.assertEqual(refs("request", whole), refs("request", v["events"]))
                previous = gone

    def test_mask_is_applied_by_the_number_of_the_message(self):
        """Потеряно ровно то, что названо планом: сообщение номер k записи есть k-е значение маски."""
        for r, s, o, c in (P1, P2, P3[0], P4):
            for kind, rates in plan96.LOSS.items():
                out = plan96.loss_mask(s["seeds"]["loss"], kind, rates[-1], 2, len(o["events"]))
                want = {n for n, (gone, e) in enumerate(zip(out, o["events"]), 1) if gone and e["kind"] in V.LOST_KINDS[kind]}
                self.assertTrue(want)
                self.assertEqual(V.lost(o["events"], {"kind": kind, "rate": rates[-1], "n": 2}, s["seeds"]["loss"]), want)

    def test_receipt_tells_when_the_service_finished(self):
        for r, s, o, c in (P1, P4):
            served = {y["ref"]: y["t_ns"] for y in c["journals"]["service"] if y["event"] == "serve"}
            got = [e for e in V.build(o, None, "full")["events"] if e["kind"] == "receipt"]
            self.assertEqual([e["returned_ns"] for e in got], [served[e["ref"]] for e in got])
            self.assertTrue(all(e["returned_ns"] < e["t_ns"] for e in got))

    def test_first_receipt(self):
        for r, s, o, c in (P1, P2, P3[0], P4):
            gone = V.lost(o["events"], {"kind": "first"})
            refs = {e["ref"] for e in o["events"] if e["obs_seq"] in gone}
            want = [next(e["ref"] for e in o["events"] if e["kind"] == "request" and e["session"] == key) for key in o["sessions"]]
            self.assertEqual((len(gone), refs), (2, set(want)))
            self.assertEqual({e["kind"] for e in o["events"] if e["obs_seq"] in gone}, {"receipt"})

    def test_masks_do_not_break_the_equality_of_late_and_hidden(self):
        r, s, o, c = P2
        mask = {"kind": "receipt", "rate": 0.25, "n": 1}
        late, none = (V.build(o, None, name, mask, s["seeds"]["loss"])["events"] for name in ("late", "hidden"))
        at = next(i for i, e in enumerate(late) if e["kind"].startswith("work_"))
        self.assertEqual(late[:at], none[:at])

    def test_lost_receipt_of_key_change_is_named(self):
        o = P1[2]
        change = {e["obs_seq"] for e in o["events"] if e["kind"] == "receipt" and e["before"] != e["after"]}
        self.assertTrue(change)
        self.assertTrue(V.key_receipt_lost(o["events"], change))
        self.assertFalse(V.key_receipt_lost(o["events"], {e["obs_seq"] for e in o["events"]} - change))


if __name__ == "__main__":
    unittest.main()
