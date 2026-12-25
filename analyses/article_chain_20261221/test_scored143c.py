import unittest
import scored143c as s


class CheckedReceipt(unittest.TestCase):
    def test_measurement(self):
        data = s.read('scored143c')
        self.assertEqual(s.digest(s.HERE/'times143c.json'),s.TRACE)
        self.assertEqual(s.read('times143c')['pins'],s.trial.pins())
        self.assertEqual(data['counts'],dict(n=60880,equal=60880))
        self.assertEqual(len(data['groups']),20*19)
        earlier = s.read('score143')['groups']
        for key,row in data['groups'].items():
            size,mode,rep,way,sub = key.split('/')
            self.assertLessEqual(row['strict_1000'],row['strict_200'])
            self.assertLessEqual(row['strict_200'],row['timely'])
            self.assertLessEqual(row['timely'],row['right'])
            self.assertEqual(row['both'],row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n'])
            if not sub.startswith('run'):
                for field in ('n','right','excluded','ambiguous'):
                    self.assertEqual(earlier[size+'/'+mode+'/switch/'+sub][field],row[field])
            if sub=='all':
                for field in ('n','timely','right','excluded'):
                    for part,n in (('q',6),('run',12)):
                        self.assertEqual(row[field],sum(data['groups'][key[:-3]+part+str(i)][field]
                                                       for i in range(n)))

    def test_deletion(self):
        d = s.read('fault143')
        self.assertEqual(d['pins'],s.trial.pins())
        self.assertEqual(sorted(d['scores']),sorted(s.trial.MODES))
        for c in d['scores'].values():
            self.assertEqual(c,dict(runs=12,eligible=12,all=12,single=0,invalidated=12))
