import unittest

from azure import project, audit, HERE, json


def observation(role='responder',time='12:00:00.001',uri='placeholder'):
    return dict(category='AuditEvent',label=role,callerIpAddress='192.0.2.1',
                time='2020-01-01T'+time+'Z', operationName='test',
                resourceId='fictional',properties=dict(requestUri=uri),resultSignature='OK')


class AzureChecks(unittest.TestCase):
    def test_only_exact_uri(self):
        rows=[observation(),observation('attacker',uri='placeholder2')]
        result=project(rows)
        self.assertEqual(result['resource']['within'],1)
        self.assertEqual(result['uri']['pairs'],0)
        self.assertNotIn('placeholder',json.dumps(result))

    def test_incomplete(self):
        result=project([observation(),observation('attacker',uri=None)])
        self.assertEqual(result['resource']['used'],2)
        self.assertEqual(result['uri']['used'],1)

    def test_exact_timing(self):
        for time,n in [('12:05:00.001',1),('12:05:00.002',0)]:
            result=project([observation('attacker',time),observation()])
            self.assertEqual(result['response']['within'],n)
            self.assertEqual(result['response']['pairs'],1)

    def test_counts(self):
        totals=json.loads((HERE/'azure_totals.json').read_text('utf8'))
        audit(totals)
        self.assertEqual(totals['address_diagnostic'],166)
        self.assertEqual(totals['uri']['pairs'],3)
        self.assertEqual(totals['response']['pairs'],2)
        totals['uri']['within']=1
        with self.assertRaises(ValueError):
            audit(totals)
