import unittest

import audit72
import worker72 as w


class Pair(unittest.TestCase):
    def test_delivery_with_copy(self):
        keys=[['s','0','1',str(i),'a','b','c'] for i in [3,4]]
        headers=[]
        rows=[]
        for k in keys:
            idx=dict(attempt=k,revision=2,transfer=k[3])
            ack=dict(idx,unit="u",active=True)
            headers.append([k,idx,ack])
            rows.append([k,dict(queue=["u","v"],due=[1,2]),1,False,
                         dict(attempt=k,old=1,new=2,reverse=False),
                         dict(attempts=keys,delta=[2,0],revision=2),False,ack])
        for kind in range(1,6):
            result,recs=w.deliver([["a","from_a_to_b"],["u","v","w"],1,kind,"python",1,rows],
                                  w.g.register_inputs(headers))
            audit72.verify(result['input'],result['updates'])
            for i,r in enumerate(recs):
                tick=max(r['prepared']['at'],r['actual']['at'])+1
                replies=w.evaluate(result['input'],i,r['actual'],r['prepared'],tick)
                self.assertEqual(replies['pool']['phases'],['q'+str(kind)])
                self.assertEqual(replies['mandatory']['phases'],['q0','q'+str(kind)])
                self.assertFalse(any(d['automatic_defender_action_authorized'] for d in replies.values()))
            result['updates'][0]['answers']['mandatory']['phases']=[]
            with self.assertRaises(ValueError):
                audit72.verify(result['input'],result['updates'])
