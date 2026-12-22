import unittest

from .task_destination_events import event_location, events_only_baseline, reconcile
from .relation import PHASES


def example():
    shared = dict(session='s',version=1,op='open',dev=74)
    opens = [dict(peer='sink',sent_ns=i,arrived_ns=i+1,
                  reply=dict(shared,task=str(i),operation=str(i),root='r'+str(i),ino=i+1,nonce='o'+str(i)))
             for i in range(2)]
    created = [dict(operation=str(i),previous=None,current='review',dev=74,ino=i+1,cookie=0)
               for i in range(2)]
    moved = [dict(created[0],previous='review',current='local',cookie=10)]
    history = [dict(peer='events',reply=dict(seq=i+1,op='drain',events=events,nonce=str(i)),
                    sent_ns=3+i*4,arrived_ns=4+i*4) for i,events in enumerate((created,moved))]
    proof = dict(peer='worker',sent_ns=10,arrived_ns=11,reply=dict(op='page',session='s',
                 version=1,task='0',operation='0',root='r0',part=2,nonce='proof'))
    return opens,history,proof,12,100


class TestEventLocation(unittest.TestCase):
    def test_move_and_retention(self):
        args = example()
        self.assertEqual(event_location(*args),'local')
        args[1][1]['reply']['events'] = []
        self.assertEqual(event_location(*args),'review')
        args[1].pop()
        self.assertIsNone(event_location(*args))

    def test_wrong_job(self):
        for k in ('session','version','task','operation','root'):
            args = example()
            args[2]['reply'][k]='foreign'
            self.assertIsNone(event_location(*args))

    def test_incomplete_or_contradictory(self):
        for k,v in [('ino',2),('cookie',0),('previous','local'),('operation','1'),('dev',True)]:
            args = example()
            args[1][1]['reply']['events'][0][k] = v
            self.assertIsNone(event_location(*args))
        for k,v in [('arrived_ns',13),('sent_ns',1),('peer','sink')]:
            args = example()
            args[1][1][k]=v
            self.assertIsNone(event_location(*args))

    def test_consensus_and_shared_failure(self):
        options = ['q0','q4']
        snapshot = dict(phases=['q0'],reason='observed_object')
        self.assertEqual(reconcile(options,snapshot,'local')['phases'],['q0'])
        for d in (None,'review'):
            self.assertEqual(reconcile(options,snapshot,d)['phases'],options)
        snapshot['phases'] = ['q4']
        self.assertEqual(reconcile(options,snapshot,'review')['phases'],['q4'])
        self.assertFalse(reconcile(options,snapshot,'review')['actionable'])

    def test_missing_snapshot_never_selects_the_kernel_baseline(self):
        for code in PHASES[1:]:
            options = ['q0', code]
            for i, directory in enumerate(('local', 'review')):
                for missing in (None, {}, False, {'reason': 'observed_object'}, {'phases': [options[i]]}):
                    self.assertEqual(reconcile(options, missing, directory)['phases'], options)
                self.assertEqual(events_only_baseline(options, directory),
                                 dict(phases=[options[i]], reason='events_only', actionable=False))

    def test_invalid_prior_cannot_imply_a_singleton(self):
        for invalid in (None, ['q5'], [], ['q0', 'q0'], ['q0', 'unknown']):
            self.assertEqual(reconcile(invalid, None, 'review')['phases'], list(PHASES))
            self.assertEqual(events_only_baseline(invalid, 'local')['phases'], list(PHASES))

    def test_nonce_reuse_across_sources_and_nonintegral_times(self):
        for which, field, value in ((0, 'nonce', 'proof'), (1, 'nonce', 'o0'), (2, 'nonce', '1'),
                                    (1, 'nonce', ''), (0, 'version', True), (2, 'version', 1.0)):
            args = example()
            (args[0][0], args[1][1], args[2])[which]['reply'][field] = value
            self.assertIsNone(event_location(*args))
        for which in range(3):
            args = example()
            (args[0][0], args[1][1], args[2])[which]['sent_ns'] = False
            self.assertIsNone(event_location(*args))
        opens, history, proof, tick, _ = example()
        self.assertIsNone(event_location(opens, history, proof, tick, 11))
        self.assertEqual(event_location(opens, history, proof, tick, 12), 'local')
