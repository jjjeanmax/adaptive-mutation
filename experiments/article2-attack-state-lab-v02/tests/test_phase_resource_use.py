from unittest import TestCase
from phase_resource_use import History, Contrast


class ResourceUseTest(TestCase):
    def setUp(self):
        self.h = History()

    def call(self,op='read_file',actor='a',sess='s',obj='k',svc='owncloud'):
        return self.h.issue(sess,actor,svc,op,obj,'args')

    def at(self,t,day='2026-04-06'):
        self.h.begin(t,day)

    def test_equal_and_prior(self):
        self.at(1)
        self.call()
        self.assertEqual(self.call()[-4:],(0,0,0,0))
        self.h.close([True,False])
        self.at(2)
        self.assertEqual(self.call()[-4:],(2,0,1,0))
        self.assertEqual(self.call(actor='b')[-4:],(0,0,0,1))
        self.assertEqual(self.call(sess='other')[-4:],(0,0,1,0))
        self.assertEqual(self.call(svc='gitlab')[-3:],(0,0,0))

    def test_replacement(self):
        self.at(1)
        self.call()
        self.call('write_file',actor='b')
        self.h.close([True,True])
        self.at(2)
        self.assertEqual(self.call()[-3:],(2,0,0))
        self.assertEqual(self.call(actor='b')[-3:],(1,0,0))
        self.assertEqual(self.call(obj='y')[-3:],(0,0,0))
        self.h.close([True,True,True])
        self.at(3)
        self.assertEqual(self.call()[-3:],(2,1,1))
        self.h.close([True])
        self.at(4,'2026-04-07')
        self.assertEqual(self.call()[-4:],(0,0,0,0))

    def test_lost_and_failed(self):
        self.at(1)
        self.call()
        self.h.close([True],lost=True)
        self.at(2)
        self.assertEqual(self.call()[-4:],(0,0,0,0))
        self.call('delete')
        self.h.close([False,False])
        self.at(3)
        self.assertEqual(self.call()[-4:],(1,0,0,0))

    def test_bad_inputs(self):
        self.at(1)
        with self.assertRaises(ValueError):
            self.call(obj='')
        with self.assertRaises(ValueError):
            self.call('commit')
        self.call()
        with self.assertRaises(ValueError):
            self.h.close([None])
        self.h.close([True])
        with self.assertRaises(ValueError):
            self.at(1)

    def test_conflicting_changes(self):
        self.at(1)
        self.call('delete')
        self.call('write_file')
        self.h.close([True,True])
        self.at(2)
        self.assertEqual(self.call()[-3:],(3,0,0))

    def test_error_budget_and_ties(self):
        m = Contrast({'x':[1,9],'y':[19,1]})
        self.assertEqual(m.predict('x')[1],1)
        self.assertEqual(m.predict('y')[1],0)
        self.assertEqual(m.predict('unknown'),(0,0))
        m = Contrast({'x':[1,9],'z':[1,9],'y':[18,0]})
        self.assertEqual(m.predict('x'),m.predict('z'))
        self.assertEqual(m.predict('x')[1],0)
        with self.assertRaises(ValueError):
            Contrast({'x':[1,0]})
