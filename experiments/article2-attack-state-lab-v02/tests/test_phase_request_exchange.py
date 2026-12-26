"""Previous corroboration is conditional and can never change a closed estimate."""
import unittest
from phase_request_exchange import Closed, History, Observer, Support
from phase_request_series import Link
from phase_request_object_choice import Choice, Question
from phase_request_repair import Hint
from test_phase_request_omission_ready import trained
from test_phase_request_recurrence import item


SCOPE = ('s','v',1)
FIELD = Hint('now','a','POST',0)
C = Choice(63, 2, Question(SCOPE,100,FIELD,frozenset({1})), 16, 63)


def append(h, i, peer, *, method='POST', before='a', after='a', ok=True, override=None):
    f = item(i,0,1,method,before)
    rid = str(i)
    record = Closed(SCOPE,i,rid,before,after,ok,peer)
    h.commit(i,(f,),(Link(rid,after),),{rid:override or record})


class ExchangeTest(unittest.TestCase):
    def test_support_uses_only_distinct_earlier_pairs(self):
        h = History(SCOPE)
        append(h,1,'p')
        append(h,2,'p')
        self.assertEqual(h.support(FIELD,C),Support(True,True))
        append(h,3,'r')
        self.assertEqual(h.support(FIELD,C),Support(True,True,True,True))
        self.assertTrue(h.support(FIELD,C._replace(yes=63,no=16)).paired)
        self.assertFalse(h.support(FIELD,C._replace(yes=17)).eligible)
        self.assertFalse(h.support(FIELD._replace(method='GET'),C).eligible)
        self.assertFalse(h.support(FIELD._replace(service=1),C).paired)
        self.assertFalse(h.support(FIELD._replace(before='other'),C).paired)
        self.assertFalse(h.support(item(4),C).eligible)

    def test_rotation_and_interrupted_series(self):
        h = History(SCOPE)
        append(h,1,'p',before='other',after='a')
        append(h,2,None,method='GET')
        append(h,3,'q')
        self.assertEqual(h.support(FIELD,C),Support(True,True,True))
        append(h,4,'x',ok=False)
        self.assertFalse(h.support(FIELD,C).uninterrupted)
        self.assertNotIn('other',h.rows)
        h.commit(5,(item(5,1),),(Link('5','a'),),{})
        self.assertFalse(h.support(FIELD,C).paired)

    def test_wrong_binding_never_adds_support(self):
        for changed in (dict(tick=1),dict(before='b'),dict(after='c'),
                        dict(scope=('s','v',2)),dict(request='b'),
                        dict(peer='2'),dict(peer=None),dict(success=1)):
            h = History(SCOPE)
            append(h,1,'p')
            v = Closed(SCOPE,2,'2','a','a',True,'q')._replace(**changed)
            append(h,2,None,override=v)
            self.assertFalse(h.support(FIELD,C).paired)

    def test_same_before_in_tick_removes_support_immediately_and_later(self):
        h = History(SCOPE)
        append(h,1,'p')
        append(h,2,'q')
        fields = FIELD,FIELD._replace(request='another')
        self.assertEqual(h.batch_support(fields,(C,C)),(Support(),Support()))
        h.commit(100,fields,(Link('now','a'),Link('another','a')),{})
        self.assertFalse(h.support(FIELD,C).paired)

    def test_repeated_peer_in_one_tick_not_counted(self):
        h = History(SCOPE)
        fields = FIELD,FIELD._replace(request='another',before='b')
        links = tuple(Link(f.request,f.before) for f in fields)
        records = {f.request:Closed(SCOPE,1,f.request,f.before,f.before,True,'p')
                   for f in fields}
        h.commit(1,fields,links,records)
        self.assertEqual([x.paired for x in h.rows.values()],[0,0])

    def test_unknown_when_order_broken(self):
        owner = Observer(SCOPE,*trained(True)[:3],(100,)*5)
        owner.begin(10,(FIELD,),complete=True)
        self.assertFalse(owner.close((Link('now','a'),),12,{}))
        self.assertFalse(owner.valid)
        est, = owner.issue(13,{})
        self.assertEqual((est.checked,est.conditional),(63,63))
