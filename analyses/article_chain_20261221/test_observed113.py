"""Small anonymous examples for receipt timing and marker diagnostics."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from observed113 import MS, fresh, first, context, signals, view, new_early


def event(t,kind,received=None,status=200):
    return dict(occurred_s=t/1000,received_s=(t if received is None else received)/1000,
                source='http' if kind in ('GET','POST') else kind,method=kind,status=status)


def triple():
    return [event(177,'GET'),event(178,'flow'),event(180,'GET')]


def answer(t,at,q=5,shift=0):
    return t*MS,at*MS,q,shift,q


class Observed(unittest.TestCase):
    def test_strict_onset_and_receipt(self):
        events=[event(120,'GET'),event(121,'auth'),event(125,'GET',200),
                event(127,'GET',140,401)]
        c=fresh(events,120*MS,250*MS,200*MS)
        self.assertEqual((c['events'],c['get'],c['after_event'],c['after_get']),(3,1,1,0))

    def test_end_excluded_and_prefix(self):
        events=[event(119,'GET'),event(122,'flow'),event(130,'GET')]
        c=fresh(events,120*MS,130*MS,200*MS)
        self.assertEqual((c['has_event'],c['has_get']),(1,0))

    def test_first_strict_request_and_deadline(self):
        seq=[answer(200,201),answer(250,450)]
        self.assertEqual(first(seq,200*MS,451*MS),1)
        self.assertIsNone(first(seq,200*MS,450*MS))
        self.assertIsNone(first([answer(250,451)],200*MS,500*MS))

    def test_same_packet_and_supersession(self):
        seq=[answer(250,310,5,1),answer(300,310,6)]
        self.assertIsNone(first(seq,220*MS,500*MS))
        self.assertEqual(first(seq+[answer(350,355)],220*MS,500*MS),2)
        self.assertIsNone(first([answer(250,320),answer(300,310,6)],220*MS,500*MS))

    def test_issue_cut_not_arrival(self):
        calls=[answer(200,265,5,1),answer(250,300)]
        self.assertEqual(view(calls,0),250*MS)
        self.assertFalse(fresh([event(235,'GET',255)],195*MS,270*MS,view(calls,0))['has_get'])

    def test_lost_and_delayed(self):
        obs=triple()
        raw=[event(160,'POST'),event(169,'POST')]+obs
        detail=context(raw,obs+[event(169,'POST',200)],200*MS,165*MS)
        self.assertEqual((detail['full_marker'],detail['same_marker']),(0,0))
        self.assertEqual((detail['block_lost'],detail['block_late'],detail['block_cases_both']),
                         (1,1,1))
        self.assertEqual(detail['entire_marker_after'],1)

    def test_not_every_missing_post_prevents_a_marker(self):
        obs=triple()
        raw=[event(159,'POST'),event(160,'POST',status=401)]+obs
        out=context(raw,obs,200*MS,179*MS)
        self.assertEqual((out['range_lost'],out['block_lost'],out['same_marker']),(1,0,1))
        self.assertEqual((out['marker_last_after'],out['entire_marker_after']),(1,0))

    def test_absence_from_unperturbed_log_has_other_causes(self):
        obs=triple()
        raw=obs+[event(179,'auth')]
        out=context(raw,obs,200*MS,100*MS)
        self.assertEqual((out['full_marker'],out['block_cases_neither']),(0,1))

    def test_different_marker_in_unperturbed_log(self):
        obs=triple()
        raw=obs+[event(160,'POST'),event(131,'GET'),event(132,'flow'),event(133,'GET')]
        out=context(raw,obs,200*MS,145*MS)
        self.assertEqual((out['full_marker'],out['same_marker']),(1,0))

    def test_no_old_triple(self):
        self.assertEqual(len(signals(triple(),280*MS)),1)
        self.assertFalse(signals(triple(),280*MS+1))

    def test_early_definition(self):
        base=answer(200,305,5,2)
        self.assertTrue(new_early(base,answer(200,205)))
        self.assertFalse(new_early(base,answer(200,305,6,2)))
        self.assertFalse(new_early(base,base))

    def test_duplicate_identity_rejected(self):
        with self.assertRaises(ValueError):
            context(triple()+[event(177,'POST')],triple(),200*MS,120*MS)
