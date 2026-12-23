from copy import deepcopy
from unittest import TestCase
from unittest.mock import patch

if __package__:
    from . import gate, compare
else:
    import gate
    import compare

from approval49 import replay, audit, independent
from reservation import monitor


class Gate(TestCase):
    @classmethod
    def setUpClass(cls):
        data = replay.load(audit,independent.INDEX)
        cls.examples = {}
        for who,_,seed,rows,packet,frame,q in replay.inputs(data):
            if frame['answer']['policy']=='ledger_phase' and frame['answer']['phases']==[q]:
                cls.examples[q]=who,seed,rows,packet,frame['tick']

    def setUp(self):
        self.who,self.seed,self.rows,self.packet,self.tick=deepcopy(self.examples['q3'])

    def call(self,arm='ledger_phase'):
        return gate.estimate(self.who,(arm,self.seed,self.rows,self.packet),self.tick)

    def rejected(self):
        for arm in ('ledger_phase','ledger_direct','phase','observable'):
            answer=self.call(arm)
            self.assertEqual((answer['valid'],answer['selected'],answer['mechanism']),
                             (False,'a0',None))
            self.assertEqual(answer['phases'],list(monitor.PHASES))

    def test_receipt_and_coordinator_boundaries(self):
        envelope = self.rows[1]['reply']
        envelope['stamp']=envelope['answer']['service']['cut']
        self.assertTrue(self.call()['valid'])
        envelope['stamp']-=1
        self.rejected()
        envelope['stamp']+=1
        self.tick=self.rows[-1]['arrived']
        self.rejected()
        self.tick=self.rows[0]['sent']+250_000_000
        self.rejected()

    def test_invalid_operation_and_history(self):
        item=self.rows[1]['reply']['answer']
        item['history'][0][2]=200.0
        self.rejected()
        item['history'][0][2]=200
        item['history'].reverse()
        self.rejected()
        item['history'].reverse()
        item['service']['secondary'][0]['id']=self.who['task']
        self.rejected()

    def test_no_other_clock_subtraction(self):
        envelope=self.rows[1]['reply']
        service=envelope['answer']['service']
        # A local monotonic origin need not be shared by the coordinator.
        delta=10**18
        for key in ('start','opened','cut'):
            service[key]+=delta
        service['secondary'][0]['returned_ns']+=delta
        service['secondary'][1]['used_ns']+=delta
        envelope['stamp']+=delta
        self.assertGreater(service['cut'],self.tick)
        self.assertEqual(self.call()['phases'],['q3'])

    def test_seed(self):
        for invalid in (False,0.0,-1,2**30,None):
            self.seed=invalid
            self.rejected()
        for valid in (0,2**30-1):
            self.seed=valid
            self.assertEqual(self.call()['phases'],['q3'])

    def test_no_prediction_for_direct(self):
        with patch.object(monitor,'classify',side_effect=AssertionError):
            for who,seed,rows,packet,tick in self.examples.values():
                for arm in ('ledger_direct','observable'):
                    answer=gate.estimate(who,(arm,seed,rows,packet),tick)
                    self.assertTrue(answer['valid'])
                    self.assertIsNone(answer['mechanism'])
                    self.assertEqual(answer['phases'],list(monitor.PHASES))

    def test_prefix_is_redacted(self):
        self.rows[0]['reply']['answer']['job']={}
        self.rejected()

    def test_history_missing_or_broken(self):
        baseline=self.call('phase')
        self.packet['history']['events'][3][1]=0
        self.assertEqual(self.call('phase'),baseline)
        self.assertFalse(self.call()['valid'])
        self.assertFalse(self.call('ledger_direct')['valid'])
        self.packet.pop('history')
        self.assertEqual(self.call()['phases'],['q0','q3'])
        self.assertEqual(self.call('ledger_direct')['selected'],'a0')

    def test_fixture_schema(self):
        for q,(who,seed,rows,packet,tick) in self.examples.items():
            for field in ('request','reply'):
                modified=deepcopy(rows)
                del modified[1]['reply']['answer']['service'][field]['dst']
                for arm in ('ledger_direct','ledger_phase'):
                    self.assertFalse(gate.estimate(who,(arm,seed,modified,packet),tick)['valid'],q)

    def test_archived_and_fault_replays(self):
        result=compare.summarize()
        self.assertEqual(result['unchanged'],dict.fromkeys(
            ('static','phase','observable','ledger_phase','ledger_direct'),320))
        phase={'after_reply':(640,240),'other_hit':(320,120),'other_key':(320,120),
               'missing_matches':(0,0),'other_copy':(0,0)}
        self.assertEqual(result['injected'].keys(),phase.keys())
        for fault,table in result['injected'].items():
            for arm, expected in [('ledger_phase',phase[fault]),('ledger_direct',(640,240))]:
                self.assertEqual(table[arm],dict(n=640,old_valid=expected[0],old_proposals=expected[1],
                                                new_valid=0,new_proposals=0))
