import unittest

from error110 import phase_at, classify, s
from availability110 import label, prefixes


class Attribution(unittest.TestCase):
    ref=([0,200,300,500],[0,4,5,0])

    def sample(self,t,end,q):
        return (t,end,q,0,q)

    def test_exact_onset(self):
        self.assertEqual(phase_at(self.ref,300,300),(4,5,1))
        self.assertEqual(phase_at(self.ref,301,302),(5,5,0))

    def test_transition_vs_stable(self):
        sample=self.sample(300,310,4)
        self.assertIn('correct_at_request',classify(self.ref,sample,sample,False))
        changed=self.sample(301,310,4)
        tags=classify(self.ref,changed,self.sample(301,305,5),True)
        self.assertIn('already_different',tags)
        self.assertIn('stable_phase',tags)
        self.assertIn('overwritten',tags)
        self.assertIn('clean_other',tags)

    def test_unknown_and_deadline(self):
        ref=([0],[5])
        for end,q,expect in ((s.DUE+1,5,'hit'),(s.DUE+2,5,'late'),(20,6,'unknown')):
            sample=self.sample(1,end,q)
            self.assertEqual(classify(ref,sample,sample,False),[expect])
        sample=self.sample(1,s.STOP,4)
        self.assertIsNone(classify(ref,sample,sample,False))

    def test_unrelated_phase(self):
        sample=self.sample(301,500,4)
        self.assertIsNone(classify(self.ref,sample,sample,False))

    def test_arrival_exactly_at_cut(self):
        ev=[dict(received_s=.2,occurred_s=.18)]
        streams={'split':ev,'conflict':ev}
        keep={k:prefixes(v,[.2,.25]) for k,v in streams.items()}
        ref=([0,170000000],[4,5])
        first=label(streams,keep,ref,0,(200000000,205000000,4,0,4))
        self.assertIn('conflict_no_event',first)
        self.assertIn('new_before_return',first)
        later=label(streams,keep,ref,0,(200000000,260000000,4,1,4))
        self.assertIn('conflict_during_wait',later)

    def test_removed_event_changes_visibility(self):
        streams={'split':[dict(received_s=.18,occurred_s=.18)],'conflict':[]}
        keep={k:prefixes(v,[.2]) for k,v in streams.items()}
        tags=label(streams,keep,([0,150000000],[4,5]),0,(200000000,210000000,4,0,4))
        self.assertIn('all_current_lost',tags)
        self.assertIn('nothing_before_return',tags)
