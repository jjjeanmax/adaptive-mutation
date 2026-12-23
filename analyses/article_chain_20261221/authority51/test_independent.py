"""Independent clock, revocation and attribution tests without reading a plan."""
import unittest

if __package__:
    from . import independent as audit
else:
    import independent as audit


class IndependentChecks(unittest.TestCase):
    def make(self, withdrawn=None, distorted=False, same_error=False):
        key = ['session','boot','task','tx',1,'slot',1]
        doc = dict(key=key,part=2,accounts=['a','b'],allowed='a',at=12,path='p',receipt='r')
        work = dict(page=['k','v'],product=['copy','v'],source='inside',field='content',
                    channel=None,arg='v')
        effects = [['a', 1+int(audit.checksum([work['product'],2])[:4],16)%97], ['b',0]]
        exposed = dict(doc,allowed='b') if same_error else doc
        transmitted = dict(doc,allowed='b') if distorted or same_error else doc
        obs = dict(work=work,begin=10,seen=13,arrived=16,assignment=transmitted)
        effect = dict(key=key,part=2,path='p',receipt='r',payload=audit.checksum(work),
                      effects=effects,at=17)
        early = withdrawn is not None and withdrawn < 19
        review = dict(at=18,revoked=early,doc=exposed)
        last = dict(at=24,revoked=withdrawn is not None,doc=exposed)
        roles = ['q0','q5'] if early else ['q5'] if same_error else ['q0']
        answer = dict(phases=roles,tick=19,automatic_defender_action_authorized=False)
        result = dict(issued=20,review=review,effect=effect,reply=dict(answer=answer))
        receipt = dict(query=15,returned=16,received=21,last=last,use=25,
                       accepted=withdrawn is None,answer_digest=audit.checksum(result))
        return (dict(obs=obs,result=result),receipt,(doc,work,14,'q0'),effects,withdrawn,10)

    def test_bad_forwarded_mandate_preserves_label(self):
        row = audit.check_one(*self.make(distorted=True))
        self.assertTrue(row['accepted'] and row['bad_copy'])
        self.assertEqual(row['choices'], [row['truth']])

    def test_common_error_accepted_but_wrong(self):
        row = audit.check_one(*self.make(same_error=True))
        self.assertTrue(row['accepted'] and row['bad_copy'])
        self.assertEqual(row['truth'],'q0')
        self.assertEqual(row['choices'],['q5'])

    def test_withdrawal_before_tick(self):
        row = audit.check_one(*self.make(withdrawn=15))
        self.assertEqual((row['period'],row['choices'],row['accepted']),
                         ('before_tick',['q0','q5'],False))

    def test_withdrawal_after_delivery_keeps_original_answer(self):
        rows = self.make(withdrawn=22)
        row = audit.check_one(*rows)
        self.assertEqual((row['period'],row['choices'],row['accepted']),
                         ('after_tick',['q0'],False))
        rows[1]['accepted'] = True
        with self.assertRaisesRegex(ValueError,'acceptance'):
            audit.check_one(*rows)

    def test_withdrawal_cannot_be_removed_from_final_read(self):
        rows = self.make(withdrawn=22)
        rows[1]['last']['revoked'] = False
        with self.assertRaisesRegex(ValueError,'owner recheck'):
            audit.check_one(*rows)

    def test_strict_use_deadline(self):
        rows = self.make()
        rows[1].update(use=10+audit.LIMIT,accepted=False)
        row = audit.check_one(*rows)
        self.assertTrue(row['timely'])
        self.assertFalse(row['accepted'] or row['in_time_at_use'])

    def test_strict_delivery_deadline(self):
        rows = self.make()
        rows[1].update(received=10+audit.LIMIT,use=12+audit.LIMIT,accepted=False)
        rows[1]['last']['at'] = 11+audit.LIMIT
        row = audit.check_one(*rows)
        self.assertFalse(row['timely'] or row['accepted'])

    def test_corrupted_digest_and_missing_acceptance(self):
        rows = self.make()
        rows[1]['accepted'] = False
        with self.assertRaisesRegex(ValueError,'acceptance'):
            audit.check_one(*rows)
        rows[0]['result']['issued'] = 1
        with self.assertRaisesRegex(ValueError,'digest'):
            audit.check_one(*rows)


if __name__ == '__main__':
    unittest.main()
