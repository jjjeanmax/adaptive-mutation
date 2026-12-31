import unittest

from phase_case_profile import Alert, ProfileFit, METHODS, LABELS


class ProfileTest(unittest.TestCase):
    def setUp(self):
        self.p = (("file","one"), ("user","two"))
        self.a = Alert("A","1",self.p)
        self.b = Alert("A","1",self.p[1:])
        self.c = Alert("B","2",())
        f = ProfileFit()
        f.add([self.a, self.b], LABELS[0])
        f.add([self.b], LABELS[1])
        f.add([self.c], LABELS[2])
        self.fit = f
        self.model = f.freeze()

    def table(self, *alerts):
        return dict(zip(METHODS,self.model.predict(alerts), strict=True))

    def test_duplicates_and_empty(self):
        for profile in (self.p*2, self.p[::-1], (("file",""),), (("missing",),)):
            with self.assertRaises(ValueError):
                Alert("A","1",profile)
        with self.assertRaises(ValueError):
            self.model.predict([])

    def test_prior_case_weights(self):
        outcomes = self.table(self.a)
        self.assertEqual(outcomes["prior"], (1/3,1/3,1/3))
        self.assertAlmostEqual(outcomes["category"][0], (1+20/3)/22)
        p = outcomes["pair"][0]
        self.assertAlmostEqual(outcomes["full"][0], (0.5+20*p)/20.5)
        self.assertAlmostEqual(self.table(self.b)["full"][0], (0.5+20*p)/21.5)

    def test_profile_evidence_has_no_id(self):
        with self.assertRaises(ValueError):
            self.model.predict([("A","1","case")])
        with self.assertRaises(TypeError):
            Alert("A","1",self.p,"unknown")

    def test_known_loss_and_unknown_profile(self):
        v = self.table(self.a)
        self.assertEqual(v["known_loss"],v["pair"])
        self.assertEqual(v["silent_loss"],self.table(self.b)["full"])
        self.assertEqual(self.table(self.b)["silent_loss"],v["pair"])
        for p in ((), (("other","entity"),)):
            self.assertEqual(self.table(Alert("A","1",p))["full"],v["pair"])

    def test_tied_alerts(self):
        pred = self.table(self.a,self.c)
        self.assertEqual(pred,self.table(self.c,self.a))
        for key, probs in pred.items():
            self.assertAlmostEqual(sum(probs),1)
            for i in range(3):
                self.assertAlmostEqual(probs[i],(self.table(self.a)[key][i]+self.table(self.c)[key][i])/2)

    def test_unseen_event(self):
        x = self.table(Alert("new","2", self.p))
        self.assertEqual(x["prior"], x["full"])
        self.assertNotEqual(x["prior"], x["detector"])
        self.assertEqual(self.table(Alert(None,None,()))["full"],x["prior"])

    def test_snapshot_is_separate(self):
        before = self.table(self.a)
        self.fit.add([self.a],LABELS[1])
        self.assertEqual(self.table(self.a),before)
        self.assertNotEqual(self.model.predict([self.a]),self.fit.freeze().predict([self.a]))

    def test_reject_incomplete_training(self):
        with self.assertRaises(ValueError):
            ProfileFit().freeze()
        with self.assertRaises(ValueError):
            self.fit.add([],LABELS[1])
        with self.assertRaises(ValueError):
            self.fit.add([self.a],"unknown")


if __name__ == "__main__":
    unittest.main()
