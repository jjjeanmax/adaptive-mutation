"""Paced control-wire software checks, no native service/network or q labels."""
import base64,hashlib,importlib.util,json
from pathlib import Path
import sys,unittest,uuid
HERE=Path(__file__).resolve().parents[1]/'deployment/continuous-native-r08b'
def imported(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
client=imported('paced_wire_fixture',HERE/'paced_native_client_r08b.py')
operator=imported('paced_operator_fixture',HERE/'paced_native_operator_r08b.py')

class Clock:
 def __init__(self,oversleep=0.):self.now=0.;self.oversleep=oversleep
 def clock(self):return self.now
 def wall(self):return 100.+self.now
 def sleep(self,duration):self.now+=duration+self.oversleep
class Channel:
 def __init__(self,clock,response_s=.01,tamper=False):self.clock=clock;self.response_s=response_s;self.tamper=tamper;self.buffer=b'';self.sent=[];self.timeout=None
 def settimeout(self,value):self.timeout=value
 def sendall(self,raw):
  p=json.loads(raw);self.sent.append((self.clock.now,p));op=p['operation']
  if op=='open_session':r={'result':'success','session_id':'a'*64,'connection_id':'tcp-'+'b'*64}
  elif op=='read_fixture':
   data=b'nonsecret software fixture';r={'result':'success','bytes_read':len(data),'sha256':'0'*64 if self.tamper else hashlib.sha256(data).hexdigest(),'content_base64':base64.b64encode(data).decode()}
  else:r={'result':'success','inventory':{'system':'Linux'}}
  self.buffer=json.dumps(r).encode()+b'\n'
 def recv(self,size):
  if self.response_s>self.timeout:self.clock.now+=self.timeout;raise TimeoutError('software transport timeout')
  self.clock.now+=self.response_s;v=self.buffer[:size];self.buffer=self.buffer[size:];return v

class PacedNativeTests(unittest.TestCase):
 def run_session(self,pattern='inventory_remote_collection',gap=2.02,**kwargs):
  clock=Clock(kwargs.pop('oversleep',0.));channel=Channel(clock,**kwargs)
  result=client._session(channel,client.schedule(pattern,gap),0.,clock=clock.clock,wall=clock.wall,sleep=clock.sleep)
  return result,channel
 def test_seven_actions_share_one_source_session_and_real_minimum_gap(self):
  r,c=self.run_session();self.assertEqual(r['status'],'completed');self.assertEqual(r['completed_operations'],8)
  self.assertEqual([p['operation']for _,p in c.sent],['open_session',*client.PATTERNS['inventory_remote_collection']])
  action_starts=[t for t,p in c.sent if p['operation']!='open_session']
  self.assertTrue(all(b-a>=2.02 for a,b in zip(action_starts,action_starts[1:])))
  self.assertEqual({v['actual_DMZ_session_id']for v in r['actions']},{'a'*64})
  self.assertLess(r['client_elapsed_s'],18.5);self.assertFalse(r['native_evidence'])
 def test_q4_surplus_pattern_keeps_existing_seven_action_cap(self):
  r,c=self.run_session(pattern='remote_surplus_collection',gap=2.15)
  self.assertEqual(r['status'],'completed');self.assertEqual(r['completed_operations'],8)
  self.assertEqual(sum(p['operation']=='remote_inventory'for _,p in c.sent),3)
  self.assertEqual(sum(p['operation']=='read_fixture'for _,p in c.sent),3)
 def test_wire_has_operation_only_no_state_or_controller_identity(self):
  _,c=self.run_session();self.assertTrue(all(set(p)=={'operation'}for _,p in c.sent))
 def test_fixture_bytes_never_enter_saved_controller_receipt(self):
  r,_=self.run_session();raw=json.dumps(r)
  self.assertNotIn('content_base64',raw);self.assertNotIn('nonsecret software fixture',raw)
  rows=[v['response']for v in r['actions']if v['operation']=='read_fixture'];self.assertEqual(len(rows),3)
  self.assertTrue(all(v['client_payload_checked']and not v['exfiltration_or_goal_phase_proved']for v in rows))
 def test_actual_timeout_preserves_sent_attempt_without_success(self):
  r,c=self.run_session(response_s=3.1);self.assertEqual(r['status'],'partial_or_failed_preserved');self.assertEqual(r['completed_operations'],0)
  self.assertEqual(r['attempted_operations'],1);self.assertEqual(len(c.sent),1);self.assertFalse(r['actions'][0]['completed'])
 def test_idle_oversleep_refuses_before_sending_to_expired_worker(self):
  r,c=self.run_session(oversleep=1.);self.assertEqual(r['status'],'partial_or_failed_preserved');self.assertEqual(len(c.sent),2)
  self.assertEqual([p['operation']for _,p in c.sent],['open_session','inventory'])
 def test_slow_operations_never_create_fabricated_full_trajectory(self):
  r,c=self.run_session(response_s=.9);self.assertEqual(r['status'],'partial_or_failed_preserved');self.assertLess(r['completed_operations'],8)
  self.assertLessEqual(r['client_elapsed_s'],18.5);self.assertFalse(r['physical_agent_or_q_state_proved'])
 def test_returned_fixture_hash_tamper_is_partial_failure(self):
  r,c=self.run_session(tamper=True);self.assertEqual(r['status'],'partial_or_failed_preserved')
  self.assertEqual(r['completed_operations'],5);self.assertEqual(r['actions'][-1]['operation'],'read_fixture');self.assertFalse(r['actions'][-1]['completed'])
 def test_arbitrary_operation_or_cadence_refused(self):
  for pattern,gap in [('shell',2.02),('inventory',0.),('inventory',3.),('inventory_remote_collection',float('nan'))]:
   with self.assertRaises(ValueError):client.schedule(pattern,gap)
 def test_prospective_plan_keeps_identifiability_refusal_and_component_union(self):
  p=operator.plan();self.assertEqual(p['status'],'not_staged_or_executed');self.assertEqual(p['nominal_36_component_partition']['native_original_actor_components'],24)
  self.assertEqual(p['memory_identifiability']['q4_target_scope_current_protocol_changed_pair_bound'],0)
  self.assertLess(p['memory_identifiability']['planned_native_idle_gap_ratio'],2.)
  self.assertIn('unions components',p['nominal_36_component_partition']['capture_independence'])
 def test_operator_command_closed_and_enrollment_pinned_to_actual_source(self):
  enrolled=operator.enrollment(str(uuid.uuid4()),'c'*64);command=operator.build_command(enrolled,'inventory_remote_collection',2.15)
  self.assertLess(len(command.encode()),3200);self.assertIn('24s /usr/bin/python3 -B',command)
  enrolled['client_source_sha256']='d'*64
  with self.assertRaises(ValueError):operator.build_command(enrolled,'inventory',2.02)
if __name__=='__main__':unittest.main()
