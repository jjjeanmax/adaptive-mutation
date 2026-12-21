from hashlib import sha256
from itertools import permutations, product
import unittest

from .task_pairs import observe, release
from .change_trial.eve_pairs import assess


KEY = dict(session='s',task='t',operation='o',version=1)
DATA = bytes(range(64))


def part(pairs, active, pos):
    def event(peer, start, **fields):
        return dict(peer=peer, sent_ns=start, arrived_ns=start+1, request={'hidden':'never inspected'},
                    reply=dict(KEY,nonce=peer,**fields))
    items = [DATA[r*16+c:r*16+c+4].hex() for r,c in zip(pos,(0,12))]
    return (event('grant',1,pairs=pairs,active=active),
            event('reader',3,data=DATA.hex(),sha256=sha256(DATA).hexdigest(),
                  op='deliver',resource='file',parts=1),
            event('executor',5,products=items[::-1],part=1))


class FieldPairs(unittest.TestCase):
    def test_complete_domain(self):
        for perm,a,i,j in product(permutations(range(4)),range(2),range(2),range(2)):
            pairs = [list(perm[:2]),list(perm[2:])]
            rows = [pairs[i][0],pairs[j][1]]
            grant,read,prep = part(pairs,a,rows)
            other = dict(grant,reply=dict(grant['reply'],task='neighbor'))
            result = assess(KEY,1,[grant,other],0,read,prep,7)
            r = result['scoped']
            self.assertFalse(result['foreign']['valid'])
            self.assertFalse(result['missing']['valid'])
            self.assertEqual(result['missing']['immediate'],['q0'] if i==j else ['q3','q5'])
            self.assertEqual(r['phases'],['q'+str(k) for k in range(6)])
            self.assertFalse(r['automatic_defender_action_authorized'])
            self.assertEqual(r['valid'], a in (i,j))
            if r['valid']:
                expected = 'q0' if i==j else ('q3' if i!=a else 'q5')
                self.assertEqual(r['immediate'],[expected])
                self.assertIn('q0',r['cautious'])
                self.assertIn(expected,r['cautious'])
            if i!=j:
                self.assertNotEqual(r['immediate'],result['wrong']['immediate'])
            supplied = prep['reply']['products']
            out = release(DATA,supplied,r)
            self.assertEqual(out['select'], [x for x,b in zip(supplied,(j,i)) if b==a])
            self.assertEqual(out['whole'], supplied if i==j==a else [])

    def test_invalid_or_future_observation(self):
        for index,field,val in [(0,'active',False),(0,'pairs',[[0,1],[2,2]]),(1,'sha256','x'),
                                (1,'nonce','grant'),(1,'version',True),(2,'part',2),
                                (2,'products',['00010203','00010203']),(2,'operation','neighbor')]:
            records = part([[0,1],[2,3]],0,[0,1])
            records[index]['reply'][field] = val
            r = observe(KEY,1,*records,7,10)
            self.assertFalse(r['valid'])
            self.assertEqual(len(r['immediate']),3)
            self.assertEqual(release(DATA,[],r),dict(whole=[],select=[]))
        records = part([[0,1],[2,3]],0,[0,1])
        for tick,ttl in ((6,10),(7,6),(True,10)):
            self.assertFalse(observe(KEY,1,*records,tick,ttl)['valid'])
