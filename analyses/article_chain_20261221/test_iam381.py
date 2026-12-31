"""Lightweight prefix checks with fictitious identifiers, no external data."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import iam381 as s


def event(t,k,actor="person",source="service_api",action="read"):
    return t, actor,k,action,False,("","",""),source


class ChannelAudit(unittest.TestCase):
    def test_scoring_groups(self):
        rows = [event(1,"a",action="log_in"),event(1,"a"),event(2,"a"),
                event(3,"a","other"),event(4,"b"),event(5,"b"),
                event(6,"b",source="login_portal"),event(7,"a",action="log_out"),
                event(8,"a")]
        out=s.measure(rows,list(s.forecast(rows)))
        self.assertEqual(out["all"]["n"],8)
        self.assertEqual(out["unavailable"]["n"],6)
        self.assertEqual(out["available"]["n"],2)
        for tag in s.MISSES:
            self.assertEqual(out["miss_"+tag]["n"],1)
        self.assertEqual(out["miss_other_actor_open"]["full/previous"]["counts"],[0,0,1])

    def test_hidden_key_and_future_do_not_change_forecast(self):
        prior=[event(4,"a"),event(5,"a")]
        x=list(s.forecast(prior+[event(6,"b"),event(6,"c"),event(8,"b")]))
        y=list(s.forecast(prior+[event(6,"d"),event(6,"b")]))
        self.assertEqual(x[:4],y)
        self.assertEqual(x[2][0],(None,"a","a","a",None,0))
        self.assertEqual(x[2][3],(None,None,None,None,None,0))
        self.assertIsNone(x[4][0][1])

    def test_match_375_and_retain_weighting(self):
        rows=[event(4,"a",action="log_in"), event(5,"b",action="log_in"),
              event(6,"b"),event(7,"a"),event(8,"b",action="log_out"),event(9,"a"),
              event(10,"x","other")]
        outcomes=list(s.forecast(rows))
        for a,b in zip(s.old.predict(rows),outcomes,strict=True):
            for original,new in zip(a,b[:3],strict=True):
                self.assertEqual(original.latest_open,new[0])
        out=s.measure(rows,outcomes)
        self.assertEqual(out["all"]["full/last_open"]["counts"],[3,1,1])
        self.assertEqual(out["all"]["full/last_open"]["person_means"],[.375,.125])
        self.assertEqual(out["multiple"]["n"],3)


if __name__=="__main__":
    unittest.main()
