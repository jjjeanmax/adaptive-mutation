"""Fictional marker cases only, independent of archived observations."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from train112 import markers, ordered, visible, reference, report, MS, STOP


def event(kind,t,at=None,status=200):
    return dict(source='http' if kind in ('GET','POST') else kind,method=kind,
                status=status,occurred_s=t/1000,received_s=(t if at is None else at)/1000)


def triple(t):
    return [event('GET',t-3),event('flow',t-1),event('GET',t)]


def tags(events):
    return [tag for _,tag in markers(ordered(events))]


class Marker(unittest.TestCase):
    def test_inclusive_3ms(self):
        self.assertEqual(tags(triple(150)),['without_post'])
        self.assertEqual(tags(triple(150)[:2]+[event('GET',150.000001)]),[])

    def test_post_boundary_and_status(self):
        self.assertEqual(tags([event('POST',130)]+triple(150)),['with_post'])
        self.assertEqual(tags([event('POST',129.999999)]+triple(150)),['without_post'])
        self.assertEqual(tags([event('POST',131,status=401)]+triple(150)),['without_post'])

    def test_intervening_source_breaks_triple(self):
        self.assertEqual(tags(triple(150)[:2]+[event('auth',149.5),event('GET',150)]),[])
        self.assertEqual(tags(triple(150)[:2]+[event('GET',150,status=404)]),[])

    def test_time_order_and_tie(self):
        self.assertEqual(tags(list(reversed(triple(150)))),['without_post'])
        tied=[event('GET',150),event('flow',150),event('GET',150),event('POST',150)]
        self.assertEqual(tags(tied),['without_post'])
        self.assertEqual(tags([tied[3]]+tied[:-1]),['with_post'])
        self.assertEqual(tags([tied[0],tied[2],tied[1]]),[])

    def test_receipt_strict_and_late_post(self):
        triple0=triple(150)
        triple0[-1]=event('GET',150,200)
        self.assertEqual(visible(ordered(triple0),4)[100],[])
        rows=ordered([event('POST',130,200)]+triple(150))
        self.assertEqual(visible(rows,4)[100],[(150*MS,'without_post')])
        self.assertEqual(visible(rows,5)[100],[(150*MS,'with_post')])

    def test_late_intervening_event(self):
        rows=ordered(triple(150)+[event('auth',148,205)])
        self.assertEqual(len(visible(rows,4)[100]),1)
        self.assertEqual(visible(rows,5)[100],[])

    def test_age_by_last_event_and_context_before_window(self):
        rows=ordered([event('POST',80)]+triple(100))
        self.assertEqual(visible(rows,4)[100],[(100*MS,'with_post')])
        self.assertEqual(visible(rows,6)[100],[])
        self.assertEqual(visible(rows,6)[200],[(100*MS,'with_post')])

    def test_overlapping_markers_count_once_per_tag_at_tick(self):
        events=triple(120)+[event('flow',121),event('GET',122),event('POST',140)]+triple(150)
        self.assertEqual(tags(events),['without_post','without_post','with_post'])
        r=dict(split='train',scenario=0,events=events,truth=[dict(time_s=0,state=0)],
               observation_end_s=24)
        out=report([r])
        scores=out['by_tick']['100']
        self.assertEqual(scores['both']['q0'],1)
        self.assertEqual(scores['without_post']['q0'],1)
        self.assertEqual(scores['with_post']['q0'],2)
        self.assertEqual(out['by_get']['all_get200']['without_post']['q0'],2)

    def test_reference_left_and_right(self):
        q=reference([dict(time_s=0,state=4),dict(time_s=.25,state=5)])
        self.assertEqual(q(250*MS,prior=True),'q4')
        self.assertEqual(q(250*MS),'q5')

    def test_no_other_split(self):
        with self.assertRaises(ValueError):
            report([dict(split='test')])

    def test_tail_excluded_from_stream_horizon(self):
        r=dict(split='train',scenario=0,events=triple(STOP/MS),truth=[dict(time_s=0,state=0)],
               observation_end_s=24)
        out=report([r])
        self.assertEqual(out['by_get']['all_get200']['either']['q0'],1)
        self.assertEqual(out['by_get']['get200_before_24s']['either']['q0'],0)
        self.assertEqual(out['by_tick']['200']['either']['q0'],0)


if __name__=='__main__':
    unittest.main()
