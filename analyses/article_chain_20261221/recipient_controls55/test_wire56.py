from unittest import TestCase

from wire56 import check, pair, uid


class WireTest(TestCase):
    def test_order_free(self):
        block, opens = pair()
        check(block, opens)
        check(block, opens[::-1])

    def test_invalid_claims(self):
        for alteration in ('side','swap','duplicate','foreign','missing','other','bool','block'):
            block, opens = pair()
            a,b = block['tasks']
            if alteration=='side':
                a['side']='regular'
            if alteration=='swap':
                opens[0]['task']=a['task']
            if alteration=='duplicate':
                a['request_ids'][2]=b['request_ids'][1]
            if alteration=='foreign':
                opens[1]['run_id']=uid()
            if alteration=='missing':
                a['request_ids'].pop()
            if alteration=='other':
                opens[0]['lease']=opens[1]['lease']
            if alteration=='bool':
                block['duration_ms']=True
            if alteration=='block':
                opens[1]['block']=uid()
            with self.subTest(alteration=alteration), self.assertRaises(ValueError):
                check(block, opens)
