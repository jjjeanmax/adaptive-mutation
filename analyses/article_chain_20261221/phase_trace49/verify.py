"""Local readback of acknowledgement identities. No new or retimed measurement."""
from collections import Counter
from pathlib import Path
import sys
import unittest

if __package__:
    from .record import ALL, digest, diagnostic_phases, project, require
else:
    from record import ALL, digest, diagnostic_phases, project, require

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'closed_loop'))
from approval49 import replay,audit,independent


def readback():
    data=replay.load(audit,independent.INDEX)
    domain=data['public']['domain']
    revision=digest(data['public']['code'])
    for i,(_,_,_,records,packet,frame,_) in enumerate(replay.inputs(data)):
        ack=data['calls'][14*i+3]
        identity=records[0]['reply']['identity']
        entry=project(identity,frame,records,packet,domain,revision)
        require(ack['reply']['identity']==identity and ack['reply']['kind']=='accept'
                and ack['inputs']['frame']=={k:frame[k] for k in ('identity','tick','answer')}
                and ack['reply']['answer']['sha']==entry['answer_id'])
        yield entry,ack['arrived'],records,packet,frame


class TestTrace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows=list(readback())

    def test_trace_counts(self):
        counts=Counter()
        self.assertEqual(len({entry['answer_id'] for entry,*_ in self.rows}),1600)
        for entry,t,_,_,_ in self.rows:
            self.assertFalse(entry['automatic_action_authorized'])
            self.assertIsNone(entry['task_valid_until_ns'])
            self.assertIsNone(entry['issued_utc'])
            result=diagnostic_phases(entry,entry['clock'],entry['identity'],t,t)
            if not entry['has_phase_estimate']:
                self.assertEqual(result,ALL)
                self.assertIsNone(entry['phases'])
                self.assertFalse(entry['evidence_ids'])
                counts['control']+=1
                continue
            self.assertEqual(result,entry['phases'])
            self.assertEqual(len(entry['evidence_ids']),4+(entry['policy']=='ledger_phase'))
            counts[len(result)]+=1
            counts['conflict']+=int(entry['reserve_conflict'])
        self.assertEqual(counts,{'control':960,1:480,2:160,'conflict':80})

    def test_scope_and_strict_boundary(self):
        for entry,t,*_ in self.rows:
            if not entry['has_phase_estimate']:
                continue
            clock,who,end=entry['clock'],entry['identity'],entry['transport_deadline_ns']
            for args in ((clock+'?',who,t,t),(clock,{},t,t),(clock,who,t,end),
                         (clock,who,t,t-1),(clock,who,0,t)):
                self.assertEqual(diagnostic_phases(entry,*args),ALL)
            self.assertEqual(diagnostic_phases(entry,clock,who,t,end-1),entry['phases'])

    def test_no_late_or_unredacted_record(self):
        entry,_,rows,packet,frame=self.rows[0]
        for order in (dict(rows[0],arrived=frame['tick']),
                      dict(rows[0],reply=dict(rows[0]['reply'],answer=dict(grant=None,job='x')))):
            with self.assertRaises(ValueError):
                project(entry['identity'],frame,[order,*rows[1:]],packet,entry['clock'],'0'*64)


if __name__=='__main__':
    unittest.main()
