import unittest

import linkage215 as m


class LinkageTests(unittest.TestCase):
    def test_strict_order(self):
        for ns,expected in [(1,'earlier'),(2,'tied'),(3,'later')]:
            self.assertEqual(m.order(ns/1e9,2e-9),expected)

    def test_session_window_and_collision(self):
        b = dict(server_session_before_id='x',received_s=m.LIMIT/1e9)
        a = dict(server_session_after_id='x',received_s=0)
        noise = [dict(a,server_session_after_id='other'),dict(a,received_s=-1e-9),
                 dict(a,received_s=b['received_s']),dict(a,received_s=1)]
        self.assertIs(m.earlier(noise+[a],b),a)
        for ambiguous in (noise,[a,a]):
            with self.assertRaises(ValueError):
                m.earlier(ambiguous,b)

    def test_direct_or_downstream(self):
        direct = dict(source='auth',request_id='a')
        indirect = dict(source='flow',request_id='x',downstream_request_id='b')
        noise = [dict(direct,source='http'),dict(indirect,downstream_request_id='y')]
        self.assertEqual(m.direct_events([direct,indirect]+noise,{'a','b'}),[direct,indirect])

    def test_changed_schema_or_duplicate_fails(self):
        binding = dict.fromkeys(m.BINDING,'x')
        a = dict.fromkeys(m.CLIENT)
        a['actual_response_binding'] = binding
        rec = dict(clients=[a],events=[],public_session_rotations=[])
        self.assertEqual(m.validate(rec),{'x':a})
        for rows in ([a,a],[dict(a,actual_response_binding=dict(binding,input_link=True))]):
            with self.assertRaises(ValueError):
                m.validate(dict(rec,clients=rows))
        event = dict.fromkeys(m.COMMON | m.EXTRA['http'])
        event.update(source='http',input_link=True)
        with self.assertRaises(ValueError):
            m.validate(dict(rec,events=[event]))

    def test_published_counts_are_not_proof_of_use(self):
        d = m.old.c.read('linkage215')
        self.assertEqual(d['inventory'],dict(runs=12,clients=6107,rotations=1473,
                                             http=6742,auth=1923,flow=635))
        self.assertIsNone(d['client_record_received_by_observer_before_B'])
        self.assertIsNone(d['task_continuity'])
        self.assertIsNone(d['external_incidents'])
        for group,n,tied in [('first_q1',18,0),('q0',2,0),('other_q1',2,2)]:
            s = d['groups'][group]
            self.assertEqual(s['client_returns_matched'],2*n)
            for key in ('pairs','distinct_requests','same_session_links','use_unknown'):
                self.assertEqual(s[key],n)
            for tag in ('occurred','received'):
                base = 'client_A_vs_B_'+tag+'_'
                self.assertEqual([s[base+k] for k in ('earlier','tied','later')],[n-tied,tied,0])
            for key in ('auth_linked','flow_linked','linked_rotations','direct_input_links',
                        'use_confirmed','use_refuted'):
                self.assertEqual(s[key],0)
