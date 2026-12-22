"""Direct checks of the canonical observation adapter (no network or actuation)."""
from itertools import combinations
import random
import unittest

import choice


class Unreadable:
    def __bool__(self):
        raise AssertionError("policy accessed the phase")

    __getitem__ = __contains__ = __len__ = __iter__ = __bool__


class ChoiceTest(unittest.TestCase):
    def test_six_states_are_not_the_old_numeric_labels(self):
        matrix = {
            "both": "0SSS0E",
            "reverse": "0EEE0S",
            "endpoint": "0000EE",
            "binding": "0SSSS0",
            "use_binding": "0000SS",
            "acquire_endpoint": "0EEEE0",
            "none": "000000",
        }
        self.assertEqual(choice.FACTS.keys(), matrix.keys())
        for facts, expected in matrix.items():
            for i, action in enumerate(expected):
                with self.subTest(facts=facts, phase=i):
                    self.assertEqual(choice.pick("PI_phase", ["q"+str(i)], facts, 11),
                                     "a"+action)

    def test_blind_arms_never_consult_state(self):
        observed = {"both":"a0", "reverse":"a0", "endpoint":"aE", "binding":"aS",
                    "use_binding":"aS", "acquire_endpoint":"aE", "none":"a0"}
        for facts, expected in observed.items():
            self.assertEqual(choice.pick("PI_obs", Unreadable(), facts, 0), expected)
            for seed in range(10):
                fallback = random.Random(seed+100000).choice(["aE","aS"])
                direct = {"endpoint":"aE","both":"aE","use_binding":"aS","reverse":"aS"}
                self.assertEqual(choice.pick("Prule", Unreadable(), facts, seed),
                                 direct.get(facts, fallback))

    def test_q0_and_invalid_state_veto(self):
        for invalid in [[], ["q0"], ["q0","q4"], ["q1","q1"], None, ["q7"],
                        ["q4",True], ["q1",5], "q3", (2,)]:
            for policy in ("Pstate","PI_phase"):
                self.assertEqual(choice.pick(policy,invalid,"binding",42),"a0")

    def test_ambiguity_and_unanimity(self):
        for facts in choice.FACTS:
            for size in range(1,7):
                for phases in combinations(choice.TABLE,size):
                    p = list(phases)
                    a = choice.pick("PI_phase",p,facts,14)
                    self.assertEqual(a,choice.pick("PI_phase",p[::-1],facts,14))
                    if "q0" in p:
                        self.assertEqual(a,"a0")
        self.assertEqual(choice.pick("PI_phase",["q1","q5"],"both",4),"a0")
        self.assertEqual(choice.pick("PI_phase",["q1","q3"],"both",4),"aS")
        self.assertEqual(choice.pick("Pstate",["q1","q5"],"reverse",4),"aS")
        self.assertEqual(choice.pick("Pstate",["q1","q4"],"both",4),"a0")

    def test_fixed_table_has_no_observation_tuning(self):
        for facts in choice.FACTS:
            for i,suffix in enumerate("0SSSES"):
                self.assertEqual(choice.pick("Pstate",["q"+str(i)],facts,4),"a"+suffix)

    def test_malformed_pilot_protocol(self):
        for policy,facts,seed in [("test","none",2),("Prule",{},3),("Prule","other",1),
                                  ("PI_phase","binding",True)]:
            with self.assertRaises(ValueError):
                choice.pick(policy,["q3"],facts,seed)
