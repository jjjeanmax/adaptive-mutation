"""Synthetic clocks only: no experiment required, no scored archive opened."""
from collections import Counter
import unittest

from stages268 import boundary, cell, phases, summarize


def row(new=False, *, work=10, issue=15, returned=24, probe=25, got=26, use=28,
        done=29, hit=1, tries=2, mask=8, limit=100):
    apply, end = (returned+1, returned+2) if new else (issue+1, issue+2)
    return (limit,100,100,100,1,work,probe,80,issue,apply,end,returned,got,use,
            done,101,tries,5,1024,mask,mask,mask if hit else 63,hit)


class Checkpoints(unittest.TestCase):
    def test_offsets(self):
        self.assertEqual([boundary(k,False) for k in range(1,5)], [0,512,1024,1536])
        self.assertEqual([boundary(k,True) for k in range(1,5)], [0,128,512,1024])
        self.assertEqual(boundary(8,False), 3584)
        self.assertEqual(boundary(9,True), 3584)

    def test_strict_stage_equality(self):
        for limit,expected in [(10,(0,0,0,0)),(15,(0,0,0,0)),(26,(1,0,0,0)),
                               (28,(1,1,0,0)),(29,(1,1,1,0)),(30,(1,1,1,1))]:
            c,_ = phases(row(),limit,3,False,True)
            self.assertEqual(tuple(c[k] for k in ('both','read','use','done')), expected)
        c,_ = phases(row(limit=26),99,3,False,True)
        self.assertEqual((c['read'], c['read_loss']), (0,1))

    def test_distinguish_early_loss(self):
        for work,issue,key in [(21,10,'only_work_late'), (11,21,'only_issue_late'),
                               (20,21,'both_late')]:
            c,_ = phases(row(work=work,issue=issue),20,3,False,True)
            self.assertEqual((c['early_loss'],c[key],c['read_loss'],c['only_prior_limit']),
                             (1,1,0,1))

    def test_sender_return_is_not_delivery(self):
        c,d = phases(row(True,returned=39),31,3,True,False)
        self.assertEqual((c['read'],c['use'],c['done'],c['returned']),(1,1,1,0))
        self.assertEqual((c['read_before_return'],c['done_without_return']), (1,1))
        self.assertEqual((d['return_to_read'],d['read_to_use'],d['read_to_done']),(-13,2,3))

    def test_second_check_and_same_offset(self):
        for new,count,signature in [(False,2,(1,1)),(True,2,(1,0)),(True,3,(0,1))]:
            c,_ = phases(row(new,tries=count),25,3,new,False)
            self.assertEqual((c['second_after_return'],c['at_512_after_return']),signature)
            self.assertEqual((c['read_loss'], c['sender_returned'],c['final_probe_late']),(1,1,1))
        c,_ = phases(row(True,returned=25),25,3,True,True)
        self.assertEqual(c['second_after_return'],0)

    def test_complete_miss_no_read(self):
        c,d = phases(row(True,got=92,hit=0,tries=9),98,3,True,True)
        self.assertEqual((c['late_audit'], c['read_loss'], c['read'],c['done']), (1,1,0,0))
        self.assertNotIn('read_to_use',d)
        self.assertEqual((c['missed_first'],c['missed_second']), (1,1))

    def test_non_singleton_is_not_a_late_correct_answer(self):
        c,_ = phases(row(mask=9),10,3,False,True)
        self.assertEqual((c['n'],c['correct'],c['early_loss'],c['excluded']),(1,0,0,0))
        c,_ = phases(row(mask=1),10,3,False,True)
        self.assertEqual((c['n'],c['correct'],c['early_loss'],c['excluded']),(1,0,0,1))

    def test_phase_threshold(self):
        for errors in (1,2):
            part = Counter()
            for idx in range(20):
                mask = 8 if idx < 16 else 1 if idx < 16+errors else 63
                c,_ = phases(row(mask=mask), 60,3,False,False)
                part.update(c)
            cell(part,16)
            self.assertEqual((part['done'],part['done_deficit'],part['done_below']),
                             (16,0,int(errors>1)))

    def test_distribution(self):
        self.assertEqual(summarize(list(range(20,0,-1))),
                         dict(n=20, median=10.5, p95=19, maximum=20))


if __name__ == '__main__':
    unittest.main()
