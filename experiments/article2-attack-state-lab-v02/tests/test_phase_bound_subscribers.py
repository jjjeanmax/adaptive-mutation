import unittest

import phase_bound_subscribers as model


class TestSubscribers(unittest.TestCase):
    def setUp(self):
        self.scope = model.Scope(1,2,3,4)
        self.old = model.Scope(1,1,1,3)
        self.future = object()
        self.owner = model.Permit(self.scope,3,7,frozenset({7}))
        self.watch = model.Waiters(self.scope,7,self.future,8,self.future,True)
        self.binding = model.bind(self.scope,self.owner,self.watch,self.old)

    def test_selected(self):
        self.assertEqual(model.predict(self.binding,self.scope,self.future,3,11,12),
                         ((1,8,8,9,63),1))

    def test_other_job(self):
        witness = self.watch._replace(pending=object())
        b = model.bind(self.scope,self.owner,witness,self.old)
        self.assertEqual(model.predict(b,self.scope,self.future,5,11,12),((32,1,1,1,63),0))

    def test_eligible_second(self):
        permit = self.owner._replace(allowed=frozenset([7,8]))
        b = model.bind(self.scope,permit,self.watch,self.old)
        self.assertEqual(model.predict(b,self.scope,self.future,5,11,12),((32,32,1,33,63),0))

    def test_reject_incomplete(self):
        for witness in (None,self.watch._replace(main=None),self.watch._replace(pending=None),
                        self.watch._replace(complete=False),self.watch._replace(complete=1),
                        self.watch._replace(primary=1),self.watch._replace(other=7),
                        self.watch._replace(scope=self.old)):
            self.assertIsNone(model.bind(self.scope,self.owner,witness,self.old))
        self.assertEqual(model.predict(None,self.scope,self.future,3,11,12),model.NONE)

    def test_authority(self):
        for info in (None,self.owner._replace(scope=self.old),self.owner._replace(requested=False),
                     self.owner._replace(allowed=frozenset()),self.owner._replace(allowed=None),
                     self.owner._replace(primary=8)):
            self.assertIsNone(model.bind(self.scope,info,self.watch,self.old))

    def test_stale(self):
        for old in (None,self.scope,self.old._replace(session=2)):
            self.assertIsNone(model.bind(self.scope,self.owner,self.watch,old))
        for scope in (self.old,self.scope._replace(document=1),self.scope._replace(session=True)):
            self.assertEqual(model.predict(self.binding,scope,self.future,3,11,12),model.NONE)

    def test_identity_deadline(self):
        for handle, col, t in ((object(),3,22),(self.future,1,22),
                               (self.future,5,10),(self.future,5,11+model.LIMIT)):
            self.assertEqual(model.predict(self.binding,self.scope,handle,col,11,t),model.NONE)

    def test_no_replay(self):
        dest = model.Receiver()
        self.assertEqual(dest.accept(self.scope,model.NONE,iter((2,3)).__next__),(2,3))
        with self.assertRaises(ValueError):
            dest.accept(self.scope,model.NONE,lambda: 5)
        self.assertIsNone(dest.registered)
