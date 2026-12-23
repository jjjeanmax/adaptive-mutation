import json
import unittest

import call_scope as c


class RequestTests(unittest.TestCase):
    def test_exact_copy_and_second_response(self):
        r = dict(eventID='old',requestID='q',sharedEventID='one',
                 requestParameters={'k':1},responseElements={'z':1})
        s = dict(r,eventID='new',sharedEventID='two',responseElements={'z':2})
        out = c.cloud([r,dict(r),s,dict(eventID='absent')])
        self.assertEqual((out['rows'],out['events'],out['request_rows']),(4,3,2))
        for mode in c.MODES:
            row = out['partitions'][mode]
            self.assertEqual(row['groups'],1)
            self.assertEqual(row['distinct_results'],1)
            self.assertEqual(row['distinct_shared'],1)
        with self.assertRaises(ValueError):
            c.cloud([r,dict(s,eventID='old')])

    def test_incomplete_pairs_do_not_support_distinct_results(self):
        r = dict(eventID='old',requestID='q',sharedEventID='one',responseElements={'x':1})
        s = dict(eventID='new',requestID='q')
        out = c.cloud([r,s])
        self.assertEqual(out['partitions']['visible']['distinct_results'],0)
        self.assertEqual(out['partitions']['visible']['distinct_shared'],0)
        self.assertEqual(c.key({'p':{'b':1,'a':2}},'p'),c.key({'p':{'a':2,'b':1}},'p'))
        self.assertNotEqual(c.key({'p':None},'p'),c.key({},'p'))

    def test_same_id_other_service(self):
        r = dict(eventID='old',requestID='q',eventSource='one')
        s = dict(r,eventID='new',eventSource='two')
        parts = c.cloud([r,s])['partitions']
        self.assertEqual(parts['requested']['groups'],1)
        self.assertEqual(parts['service']['groups'],2)

    def test_published_totals(self):
        totals = json.loads(c.SAVED.read_bytes())
        c.validate(totals)
        test = totals['test']
        self.assertEqual((test['rows'],test['events'],test['request_rows']),(24087,24079,24073))
        self.assertEqual(test['partitions']['visible']['multiplicity'],{'1':24009,'2':32})
        self.assertEqual(test['partitions']['visible']['distinct_results'],32)
        self.assertEqual(test['partitions']['visible']['distinct_shared'],32)
        self.assertEqual(totals['incident']['request_rows'],0)
        self.assertEqual(totals['incident']['events'],4950)
        self.assertEqual(totals['azure']['fields']['correlationId']['populated'],0)
        test['partitions']['visible']['multiplicity']['2'] = 1
        with self.assertRaises(ValueError):
            c.validate(totals)
