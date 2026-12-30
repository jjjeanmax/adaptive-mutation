import unittest

import phase_request_submission as a
from phase_request_work_interval import Activity, Author, link

P, U, V, X, Y, Z = (s.encode() for s in 'puvxyz')
def creator(v,w,t):
    return Author(a.Fact(P,v,a.BACKUP,t,t),w)


def begin(at=2, **changes):
    return Activity(P,U,b'work',True,at,at)._replace(**changes)


def choose(work, authors=None, *, extra=(), **kw):
    if authors is None:
        authors = (creator(X,U,1),creator(Y,U,3))
    options = dict(complete=True, one_shot=True, work_complete=True)
    return link([x.fact for x in authors]+list(extra),authors,work,P,U,7,**(options|kw))


class Work(unittest.TestCase):
    def test_strict_remains_unknown(self):
        r = choose([begin()])
        self.assertIsNone(r.strict.unique())
        self.assertEqual((r.active,r.boundary,r.author,r.earliest,r.latest),(Y,Y,None,X,Y))

    def test_scope_and_current(self):
        for changes in (dict(worker=V),dict(received=7),dict(received=10),
                        dict(scope=b'other'),dict(start=1),dict(occurred=3)):
            self.assertIsNone(choose([begin(**changes)]).active)

    def test_end_by_another_user(self):
        events = [begin(),begin(4,worker=V,start=False)]
        self.assertIsNone(choose(events).active)
        self.assertEqual(choose(events).boundary,Y)
        events.reverse()
        self.assertIsNone(choose(events).active)

    def test_tied_and_overlapping(self):
        self.assertIsNone(choose([begin(),begin(start=False)]).active)
        self.assertIsNone(choose([begin(),begin(task=b'parallel')]).active)
        r=choose([begin()],(creator(X,U,3),creator(Y,V,3)))
        self.assertIsNone(r.earliest)
        self.assertIsNone(r.latest)
        self.assertEqual((r.active,r.author),(X,X))

    def test_unknown_journal(self):
        r = choose([begin()],work_complete=False)
        self.assertIsNone(r.active)
        self.assertIsNone(r.boundary)
        for k in ('one_shot','complete'):
            r=choose([begin()],**{k:False})
            self.assertTrue(r.strict.incomplete)
            self.assertEqual(r[1:],(None,)*5)

    def test_already_bound(self):
        r=choose([begin()],extra=(a.Fact(P,Y,a.SENT,6,6),))
        self.assertEqual(r.strict.unique(),X)
        self.assertEqual(r[1:],(X,)*5)

    def test_current_or_late_send(self):
        for t in (7,8):
            r=choose([begin()],extra=(a.Fact(P,Y,a.SENT,5,t),))
            self.assertIsNone(r.strict.unique())
            self.assertEqual(r.active,Y)

    def test_missing_or_conflicting_creator(self):
        r=choose([begin()],extra=(a.Fact(P,Z,a.CREATE,6,6),))
        self.assertEqual(r[1:],(None,)*5)
        r=choose([begin()],(creator(X,V,1),creator(X,U,1),creator(Y,U,3)))
        self.assertEqual(r[1:],(None,)*5)


if __name__ == '__main__':
    unittest.main()
