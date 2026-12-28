import unittest

from phase_request_occupied_destination import Binding, Event, NONE, observe


class Occupancy(unittest.TestCase):
    key = Binding(1,2,1,7,3,9)
    peer = key._replace(task=3)
    a = Event(key,101,0,1,9)
    b = Event(peer,40,0,2,12)

    def call(self, own=(), other=(), version=40, exclusive=True, task=None, source=101):
        return observe(self.key,own,source,task or self.peer,other,version,exclusive,20)

    def test_both_channels(self):
        self.assertEqual(self.call((self.a,),(self.b,)),(1,1,1,1,1))
        self.assertEqual(self.call((),(self.b,)),(0,1,0,0,1))
        self.assertEqual(self.call((self.a,),()),(1,0,1,0,1))

    def test_capacity_expired_or_missing(self):
        self.assertEqual(self.call((),(self.b,),exclusive=False),NONE)
        self.assertEqual(self.call((),(self.b,),version=None),NONE)
        self.assertEqual(self.call((),(self.b,),source=None).conditional,0)
        self.assertEqual(self.call((),(self.b,),version=41),NONE)

    def test_unrelated_observations(self):
        for field in ('session','version','resource','recipient'):
            changed = self.peer._replace(**{field:55})
            self.assertEqual(self.call((),(self.b._replace(key=changed),),task=changed),NONE)
        self.assertEqual(self.call((),(self.b,),task=self.key),NONE)

    def test_conflict_is_not_missing(self):
        self.assertEqual(self.call((self.a,self.a._replace(destination=2)),(self.b,)).conditional,0)
        self.assertEqual(self.call((self.a._replace(destination=2),),(self.b,)),(2,1,0,0,0))

    def test_joint_error_is_unobservable(self):
        result = self.call((self.a._replace(destination=2),),(self.b._replace(destination=1),))
        self.assertEqual(result,(2,2,2,2,2))

    def test_late(self):
        self.assertEqual(self.call((),(self.b._replace(arrived=20),)),NONE)
        self.assertEqual(self.call((),(self.b._replace(arrived=21),)),NONE)

    def test_malformed(self):
        self.assertEqual(self.call((),(self.b,),exclusive=1),NONE)
        self.assertEqual(self.call((None,),(self.b,)).conditional,0)
