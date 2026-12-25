from collections import Counter
import unittest
import auth143 as external
import context143 as context
import score143 as s


class ArchivedTiming(unittest.TestCase):
    def test_pins_and_counts(self):
        for module,sha in ((s.trial,s.inline.TRACE),(s.inline,s.SECOND)):
            self.assertEqual(s.digest(s.HERE/(module.NAME+'.json')),sha)
            self.assertEqual(s.read(module.NAME)['pins'],module.pins())
        data = s.read('score143')
        self.assertEqual(data['counts'],dict(original=48704,equal=48704,repeat=60880,same=60880))
        self.assertEqual(len(data['groups']),7*(8*3+10*2))
        ref = s.read('stream141')['totals']
        for key,row in data['groups'].items():
            parts = key.split('/')
            sub = parts[-1]
            old = ref[parts[1]+'/'+sub+'/cautious']
            self.assertEqual(row['n'],old['n'])
            self.assertLessEqual(row['timely'],row['right'])
            self.assertLessEqual(row['strict_1000'],row['strict_200'])
            self.assertLessEqual(row['strict_200'],row['timely'])
            self.assertEqual(row['both'],row['timely']*5>=row['n']*4 and row['excluded']*20<=row['n'])
            self.assertEqual(row['right'],old['right'])
            self.assertLessEqual(row['excluded'],old['excluded'])
            if sub=='all':
                tag = '/'.join(parts[:-1])
                for field in ('n','right','excluded','timely','ambiguous'):
                    self.assertEqual(row[field],sum(data['byrun'][tag+'/'+str(i)][field] for i in range(12)))
                    self.assertEqual(row[field],sum(data['groups'][tag+'/q'+str(i)][field] for i in range(6)))

    def test_reference_overlaps(self):
        data = s.read('context143')
        self.assertEqual(data['first'],s.inline.TRACE)
        self.assertEqual(data['collisions']['16']['mixed'],[[20,6]])
        self.assertEqual(data['collisions']['48']['mixed'],[[1,2]])
        for row in list(data['archives'].values())+list(data['groups'].values()):
            self.assertEqual(row['right']+row['lost'],row['original_right'])
            self.assertEqual(row['excluded']+row['saved'],row['original_excluded'])

    def test_identity_and_strict_prefix(self):
        rows = [(0,('a','s',(0,'a'),'GET'),('y',200)),
                (0,('b','y',(1,'b'),'GET'),('y',200)),
                (1,('c','y',(0,'c'),'GET'),('y',200))]
        histories = [tuple(h) for h,call in context.prefixes(rows,{})]
        self.assertEqual([len(x) for x in histories],[0,0,2])
        self.assertEqual(context.widen(histories[2],0,'GET',8),11)
        self.assertEqual(context.widen(histories[2],0,'POST',8),8)
        self.assertEqual(context.widen(histories[2],0,'GET',1),1)
        self.assertEqual(context.widen(histories[2],0,'GET',63),63)

    def test_canonical_equality(self):
        def signature(a,b,c):
            return context.canonical([(a,b,'GET',200,None,None)],(a,c,'POST'))
        self.assertEqual(signature(0,8,7),signature(2,'x','y'))
        self.assertNotEqual(signature(0,8,7),signature(0,8,8))

    def test_collision_table(self):
        d = external.summarize({0:Counter({'0':2,'1':4}),1:Counter({'0':3})})
        self.assertEqual([d['min_wrong'],d['max_right'],d['mixed_sessions']],[2,7,6])
        audit = s.read('auth143')
        self.assertEqual(audit['files'],external.FILES)
        for group in audit['collisions'].values():
            self.assertEqual(group['n'],67352)
            self.assertEqual(group['min_wrong']+group['max_right'],group['n'])
            self.assertEqual(sum(group['mixed_by_label']),group['mixed_sessions'])
