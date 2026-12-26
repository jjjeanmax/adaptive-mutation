"""Only synthetic slices. Neither this module nor its tests run the archive."""
import unittest
from unittest.mock import patch
from pathlib import Path
import paceoffset173 as p
from phase_request_series import Intake, Query, Link


def item(i,key='k',after=None):
    req = f'r{i}'
    return i,Intake(Query(req,key,7,'GET'),1),Link(req,key if after is None else after)


def batch(t,i,key='k',after=None):
    return t,(item(i,key,after),)


def project(groups,lost,unknown=()):
    n = sum(len(g) for _,g in groups)
    base = tuple(63 if i in lost else 2 for i in range(n))
    chosen = tuple(63 if i in unknown else 2 for i in range(n))
    return p.project(groups,lost,(base,chosen,base,chosen))


class Pace(unittest.TestCase):
    def test_strict_rate_gate(self):
        for history,tick,ok in (((0,2,4),7,True),((0,2,4),8,False),
                                ((0,2,6),8,False),((0,4,6),8,False),
                                ((0,2,2),4,False),((0,2,4),4,False),
                                ((0,2,None),7,False),((0,2),3,False)):
            self.assertEqual(p.eligible(history,tick),ok)

    def test_no_visible_vote_or_unconfirmed_carry(self):
        self.assertEqual(p.choose(63,8,8,False,(0,1,2),3),(63,63,63,8))
        self.assertEqual(p.choose(63,63,63,True,(0,1,2),3),(63,63,63,63))
        self.assertEqual(p.choose(63,63,8,True,(0,1,2),3),(63,8,8,8))
        self.assertEqual(p.choose(63,63,8,True,(0,1,2),4),(63,8,63,8))

    def test_repeated_timestamps_are_not_deduplicated(self):
        groups = [batch(10,0),(20,(item(1),item(2))),batch(30,3),batch(40,4)]
        self.assertEqual(project(groups,{4})[4],(63,2,63,2))
        groups.append(batch(50,5))
        self.assertEqual(project(groups,{5})[5],(63,2,2,2))
        self.assertEqual(project(groups,{1,5})[5],(63,2,63,2))

    def test_current_peers_do_not_vote(self):
        groups = [batch(i*10,i) for i in range(3)]
        for peers in ((item(3),item(4)),(item(4),item(3))):
            self.assertEqual(project(groups+[(30,peers)],{4})[4],(63,2,2,2))

    def test_hidden_predecessor_and_scoped_rotation(self):
        groups = [batch(0,0),batch(10,1,after='x'),batch(20,2,'x'),batch(30,3,'x')]
        self.assertEqual(project(groups,{3})[3],(63,2,2,2))
        self.assertEqual(project(groups,{1,3})[3],(63,2,63,2))
        self.assertEqual(project(groups[:-1]+[batch(30,3,'other')],{3})[3],(63,2,63,2))
        with self.assertRaises((ValueError,AssertionError)):
            project(groups[:-1]+[batch(30,3)],{3})

    def test_rotation_must_be_last_in_its_group(self):
        groups = [(10,(item(0,'k','x'),item(1))),batch(20,2,'x'),batch(30,3,'x'),batch(40,4,'x')]
        self.assertEqual(project(groups,{1,4})[4],(63,2,2,2))
        self.assertEqual(project(groups,{0,4})[4],(63,2,63,2))

    def test_offsets_cover_each_position(self):
        for width in p.WIDTHS:
            sets = [p.hidden(73,width,i) for i in range(10*width)]
            self.assertEqual({sum(j in s for s in sets) for j in range(73)},{width})

    def test_synthetic_capture_does_not_read_labels(self):
        groups = [batch(t,t) for t in range(10)]
        baseline = {}
        for width in p.WIDTHS:
            for offset in range(10*width):
                lost = p.hidden(10,width,offset)
                columns = [(63,63,63,63) if i in lost else (2,2,2,2) for i in range(10)]
                baseline[width,offset] = p.c.model.stored(columns)
        entries = {f'{i}/{w}/{o}':v for i in range(12) for (w,o),v in baseline.items()}
        with (patch.object(p,'original',return_value=entries),
              patch.object(p.c.model.b.m,'source',return_value=range(12)),
              patch.object(p.c.model.b.m,'incoming',side_effect=lambda x:x),
              patch.object(p.c.c.r,'batches',return_value=groups),
              patch.object(p.previous,'reference',side_effect=AssertionError),
              patch.object(p.previous,'capture',side_effect=AssertionError)):
            out = p.capture(Path('.'))
        self.assertEqual(len(out['entries']),720)
        self.assertEqual(tuple(out['variants']),p.VARIANTS)


if __name__=='__main__':
    unittest.main()
