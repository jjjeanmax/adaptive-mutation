import unittest

from phase_request_transaction_binding import Binding, Event, resolve, UNRESOLVED


class TaskDelivery(unittest.TestCase):
    key = Binding(1,2,1,3,7,5)
    old = Event(key,31,0,1,3)
    new = Event(key,11,0,2,4)

    def test_equal_source_time(self):
        self.assertEqual(resolve(self.key,(self.old,self.new),11,9),(0,2,2))
        self.assertEqual(resolve(self.key,(self.new,self.old),11,9),(0,2,2))
        replay = self.old._replace(arrived=5)
        self.assertEqual(resolve(self.key,(self.new,replay),11,9),(0,1,2))

    def test_missing_and_late(self):
        for batch in ((self.old,),(self.old,self.new._replace(arrived=9)),
                      (self.old,self.new._replace(arrived=10))):
            self.assertEqual(resolve(self.key,batch,11,9),(1,1,0))
        self.assertEqual(resolve(self.key,(self.old,),None,5),(1,1,0))

    def test_neighbour_or_old_attempt(self):
        for name in self.key._fields:
            other = self.key._replace(**{name:33})
            self.assertEqual(resolve(self.key,(self.old,self.new._replace(key=other)),11,9),(1,1,0))

    def test_conflict_and_repetition(self):
        self.assertEqual(resolve(self.key,(self.new,self.new),11,9),(2,2,2))
        self.assertEqual(resolve(self.key,(self.new,self.new._replace(destination=1)),11,9),
                         (0,1,0))

    def test_revision_is_not_evidence_against_common_error(self):
        false = self.new._replace(destination=1)
        self.assertEqual(resolve(self.key,(self.old,false),11,9),(1,1,1))

    def test_broken_or_nonsensical(self):
        for k in ('second','arrived','destination','revision'):
            self.assertEqual(resolve(self.key,(self.new._replace(**{k:True}),),11,9), UNRESOLVED)
        self.assertEqual(resolve(self.key,(self.new._replace(second=1),),11,9), UNRESOLVED)
        self.assertEqual(resolve(self.key,(),11,9), UNRESOLVED)
        self.assertEqual(resolve(self.key,(self.new,),False,9).revision,0)
        self.assertEqual(resolve(self.key._replace(attempt=True),(self.new,),11,9), UNRESOLVED)
