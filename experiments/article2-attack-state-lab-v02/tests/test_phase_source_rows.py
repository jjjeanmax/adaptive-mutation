from itertools import count
import unittest

from phase_source_rows import Job, Need, SOURCE, TRIPLE, packet, release, unpack, register
from phase_row_dependency import estimate

JOB = Job(2,3,1,5)
ROWS = (1,3,5)
DATA = SOURCE.pack(*range(32))


class SourceRowTest(unittest.TestCase):
    def test_removal_of_both_fields(self):
        for subset in range(1,256):
            allowed = tuple(i for i in range(8) if subset & (1<<i))
            result = unpack(packet(DATA,allowed,1))
            self.assertEqual(result,tuple((i,2*i,2*i+1) for i in allowed))
        self.assertEqual(len(unpack(packet(DATA,ROWS,0))),16)

    def test_rule_masks(self):
        for waiting,limits in [(None,[0,0,0,1,1]),(Need(JOB,ROWS),[0,0,0,1,0]),
                               (Need(JOB,(0,3,5)),[0,1,1,1,1]),
                               (Need(JOB._replace(version=4),ROWS),[0,0,0,1,1])]:
            for code,limit in enumerate(limits):
                result = release(JOB,ROWS,waiting,code,count(1).__next__)
                self.assertEqual(result[-1],limit)
                self.assertEqual(result[:3],(0,0,0) if code in (0,3) else (1,2,3))

    def test_assignment_update(self):
        alter = (0,3,5)
        need = Need(JOB,alter)
        for arm in (1,2,4):
            self.assertEqual(release(JOB,ROWS,need,arm,count(1).__next__)[-1],1)
            self.assertEqual(release(JOB,alter,need,arm,count(1).__next__)[-1],0)

    def test_wrong_job_or_clock(self):
        proposal = estimate(JOB,ROWS,None)
        for target in (JOB._replace(attempt=3),JOB._replace(consumer=0)):
            with self.assertRaises(ValueError):
                register(proposal,target,4,1,count(2).__next__)
        with self.assertRaises(ValueError):
            register(proposal,JOB,4,3,count(1).__next__)

    def test_bad_scope(self):
        for scope in ((),None,(True,),(3,3),(16,)):
            with self.assertRaises(ValueError):
                packet(DATA,scope,1)
            with self.assertRaises(ValueError):
                release(JOB,scope,None,3,count(1).__next__)
        for mode in (-1,True,5):
            with self.assertRaises(ValueError):
                release(JOB,ROWS,None,mode,count(1).__next__)

    def test_bad_wire(self):
        one,two = TRIPLE.pack(1,4,5),TRIPLE.pack(2,4,5)
        for payload in (b"",one+one,two+one,one[:-1],TRIPLE.pack(16,0,0)):
            with self.assertRaises(ValueError):
                unpack(payload)
        with self.assertRaises(ValueError):
            packet(DATA[:-1],ROWS,1)
