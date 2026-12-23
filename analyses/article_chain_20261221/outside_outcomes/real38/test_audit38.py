from unittest import TestCase

from audit38 import audit,load,record


class Records(TestCase):
    def setUp(self):
        self.rows,self.timeline = load()
        self.index = next(i for i,r in enumerate(self.timeline) if r['dismissals'])

    def test_primary(self):
        result = audit(self.rows,self.timeline)
        for group,n,bot,user,old,first,auto in (
                ('first',29,29,0,9,23,1),('change',1,0,1,0,1,0),('second',24,0,24,17,18,9)):
            r=result[group]
            for name in ('count','any_before','approved_version','at_least_60','before_last','run_before'):
                self.assertEqual(r[name],n)
            self.assertEqual((r['bot'],r['other_user'],r['old_approvals'],r['before_first'],
                              r['auto_event'],r['run_link']),(bot,user,old,first,auto,0))

    def test_version(self):
        self.rows[0]['head']='not_this_version'
        with self.assertRaisesRegex(ValueError,'approval version'):
            audit(self.rows,self.timeline)

    def test_outcome(self):
        self.rows[0]['merge']='other'
        with self.assertRaisesRegex(ValueError,'platform outcome'):
            audit(self.rows,self.timeline)

    def test_unknown_actor(self):
        r=next(x for x in self.rows[-1]['reviews'] if x[0]=='APPROVED')
        r[4]=None
        result=record(self.rows[-1],self.timeline[-1])
        self.assertEqual((result['other_user'],result['unknown']),(0,1))

    def test_missing_dismissal(self):
        self.timeline[self.index]['dismissals'].pop()
        with self.assertRaisesRegex(ValueError,'dismissals'):
            audit(self.rows,self.timeline)

    def test_wrong_dismissal(self):
        self.timeline[self.index]['dismissals'][0][3]='other'
        with self.assertRaisesRegex(ValueError,'dismissal link'):
            audit(self.rows,self.timeline)

    def test_late_approval(self):
        r=next(x for x in self.rows[0]['reviews'] if x[0]=='APPROVED')
        r[1]=self.rows[0]['merged']
        with self.assertRaisesRegex(ValueError,'approval version'):
            audit(self.rows,self.timeline)

    def test_lost_record(self):
        with self.assertRaisesRegex(ValueError,'selection'):
            audit(self.rows[:-1],self.timeline)
