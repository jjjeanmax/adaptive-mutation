"""Software checks. No external incident labels."""
from copy import deepcopy
import unittest

from verify import HERE, read, summarize, decide, json, ALL


class UseChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.journals = read(HERE/'records')

    def test_exact(self):
        self.assertEqual(summarize(self.rows,self.journals),json.loads((HERE/'result.json').read_bytes()))

    def test_audit_cannot_follow_the_decision(self):
        r = self.rows[0]
        with self.assertRaises(ValueError):
            decide(r['records'],r['records'][-1]['received'])

    def test_other_transaction(self):
        records = deepcopy(self.rows[0]['records'])
        records[1]['reply']['op'] = 'mismatched'
        with self.assertRaises(ValueError):
            decide(records,self.rows[0]['tick'])

    def test_changed_audit(self):
        records = deepcopy(self.rows[0]['records'])
        records[-1]['reply']['result'][0][0] = 'changed'
        result = decide(records,self.rows[0]['tick'])
        self.assertEqual(result['checked']['phases'],ALL)
        self.assertEqual(result['common']['phases'],ALL)

    def test_changed_source_log(self):
        journals = deepcopy(self.journals)
        journals['authority'][0]['nonce'] = 'changed'
        with self.assertRaises(ValueError):
            summarize(self.rows,journals)
