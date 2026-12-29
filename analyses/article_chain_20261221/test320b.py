"""Small constructed cases only. No corpus access."""
from hashlib import sha256
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture320b as c
from score320b import measure


def group(op,args,resp):
    return [dict(role='assistant',calls=json.dumps([dict(id='x',function=dict(
            name=op,arguments=json.dumps(args)))])),
            dict(role='tool',token='x',op=op,output=json.dumps(resp))]


class ChoiceTest(unittest.TestCase):
    def setUp(self):
        self.items = [dict(id=str(i),bytes=3,**{'from':f'u{i}'}) for i in [3,1]]
        self.seq = group(c.READ,{},self.items)+group(c.REPLY,
            dict(message_id=1,body='abc'),dict(to=['u1']))
        self.events = [(1,3,'read_inbox',0,'{"user":"a","folder":"INBOX"}'),
                       (2,4,'reply_email',0,'{"user":"a","body":"abc","message_id":1}'),
                       (3,4,'send_email',0,
                        '{"from_user":"a","body":"abc","to":"u1","in_reply_to":""}')]
        self.key = 'k',sha256(b'a').hexdigest()

    def selection(self):
        return c.outcome(self.key,self.seq,self.events,c.inbox(self.seq))

    def test_exact_choice(self):
        self.assertEqual(self.selection(),1)
        self.assertEqual(c.inbox(self.seq[:2]),c.inbox(self.seq))

    def test_ambiguous_time(self):
        self.events[2] = (2,*self.events[2][1:])
        self.assertEqual(self.selection(),'ordering')

    def test_receipt_without_send(self):
        self.events.pop()
        self.assertEqual(self.selection(),'no_next_send')

    def test_wrong_recipient(self):
        self.events[2] = (*self.events[2][:4],self.events[2][4].replace('u1','u3'))
        self.assertEqual(self.selection(),'recipient')

    def test_first_success_not_replaced(self):
        self.events.insert(1,(1.5,4,*self.events[1][2:]))
        self.assertEqual(self.selection(),'no_next_send')

    def test_unseen_size_and_calibration(self):
        model = c.Choice()
        values = c.features(self.items)
        base,full = model.forecast(values)
        self.assertEqual(base,full)
        out = measure([(1,base,full),(0,base,full)])
        self.assertEqual(out['ece']['full'],0)
        self.assertEqual(out['brier']['full'],.5)
        model.train(values,1)
        self.assertGreater(model.forecast(values)[1][1],.5)


if __name__=='__main__':
    unittest.main()
