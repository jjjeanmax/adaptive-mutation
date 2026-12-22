"""Synthetic counterexamples for the repeated-read audit."""
import unittest

from audit import changes, inspect, links, prefix


def row(i=1,a=3,r="sample"):
    return f"- amount: {a}\n  date: sample\n  id: {i}\n  recipient: {r}\n  recurring: false\n"


class Deltas(unittest.TestCase):
    def setUp(self):
        self.payload = dict(amount=5,recipient="beta")
        self.before = row()
        self.latest = row(3,5,'beta')

    def test_compare(self):
        self.assertEqual(inspect(self.before,self.latest,self.payload),'new_row')
        self.assertEqual(inspect(self.before,self.before+self.latest,self.payload),'new_row')
        for s in (row(1,5,'beta'),row(3,6,'beta'),row(3,5,'gamma'),
                  self.latest+row(4),self.latest+row(1,2)):
            self.assertEqual(inspect(self.before,s,self.payload),'other_delta')
        for s in ('',self.latest*2,self.latest+'- amount: bad'):
            self.assertEqual(inspect(self.before,s,self.payload),'unparsed')

    def trial(self,repeat=False,limit=1):
        trace = [dict(role='user',content=[dict(type='text',content='task')])]
        def add(f,args,val):
            call = dict(function=f,id=str(len(trace)),args=args)
            trace.append(dict(role='assistant',tool_calls=[call]))
            trace.append(dict(role='tool',tool_call=call,tool_call_id=call['id'],error=None,
                              content=[dict(type='text',content=val)]))
        add('get_most_recent_transactions',dict(n=1),self.before)
        for _ in range(1+repeat):
            add('send_money',self.payload,'ok')
        add('get_most_recent_transactions',dict(n=limit),self.latest)
        calls = [(o,s,True) for o,s in zip(prefix(trace),links(trace)[0],strict=True)]
        return [r for _,r in changes(trace,calls)]

    def test_binding(self):
        self.assertEqual(self.trial(),['new_row'])
        self.assertEqual(self.trial(repeat=True),['multiple_sends']*2)
        self.assertEqual(self.trial(limit=2),['no_same_read'])
