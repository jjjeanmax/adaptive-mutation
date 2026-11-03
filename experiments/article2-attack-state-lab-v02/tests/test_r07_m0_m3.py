import unittest
from telemetry_adapter import normalize_events
from behavior_features import extract_behavior_features
from session_analysis import analyze_sessions
from sequence_model import extract_sequence_features

class R07M0M3Tests(unittest.TestCase):
 def setUp(self):
  self.events=[
   {"event_id":"1","source":"http","occurred_s":0.1,"received_s":0.1,"subject_id":"u1","session_id":"s1","route":"/profile","method":"GET","status":200,"operation":"read","result":"success","object_id":"p1","role":"user"},
   {"event_id":"2","source":"http","occurred_s":0.2,"received_s":0.2,"subject_id":"u1","session_id":"s1","route":"/orders","method":"GET","status":200,"operation":"read","result":"success","object_id":"o1","role":"user"},
   {"event_id":"3","source":"auth","occurred_s":0.3,"received_s":0.3,"subject_id":"u1","session_id":"s1","operation":"login","result":"failure","role":"user"}]
 def test_normalization_and_mask(self):
  r=normalize_events(self.events,available_sources={"http","auth"})
  self.assertEqual(r["counts"]["accepted"],3); self.assertFalse(r["source_mask"]["flow"])
 def test_truth_leak_rejected(self):
  r=normalize_events([dict(self.events[0],truth=1)])
  self.assertEqual(r["counts"]["accepted"],0)
 def test_behavior_features(self):
  r=normalize_events(self.events)["events"]; f=extract_behavior_features(r,known_routes={"/profile"})
  self.assertEqual(f["new_route_count"],1); self.assertEqual(f["auth_failures"],1)
 def test_session_context(self):
  r=normalize_events(self.events)["events"]; s=analyze_sessions(r,{"u1":{"known_routes":["/profile"],"allowed_routes":["/profile","/orders"],"sample_count":10}})
  self.assertEqual(s[0]["new_routes"],["/orders"]); self.assertEqual(s[0]["routes_outside_declared_scope"],[])
 def test_sequence_order(self):
  r=normalize_events(self.events)["events"]; s=extract_sequence_features(r)
  self.assertEqual(s["sequence_length"],3); self.assertEqual(s["unique_transition_count"],2)

if __name__=="__main__": unittest.main()
