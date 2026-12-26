import unittest

from phase_request_argument import ArgumentSlot, Bound, Origin, Supplied, Work, ALL, LIMIT


WORK = Work('s','t',1,'r',0,2)


class Holder:
    def __eq__(self, other):
        raise AssertionError('no equality on parameter values')


class SourceTest(unittest.TestCase):
    def setUp(self):
        self.a = Supplied(WORK,Holder())
        self.b = Supplied(WORK,Holder())

    def slot(self, expected='order'):
        return ArgumentSlot(WORK,10,self.a,self.b,expected)

    def test_selected_reference_is_passed_through(self):
        for selected, code in ((self.a,'order'),(self.b,'prior')):
            args = (selected.holder,4)
            for target in ('order','prior','',None,Holder()):
                item = self.slot(target)
                r = item.take(WORK,args,10)
                self.assertIs(r.inputs,args)
                match = ('match' if code == target else 'deviation') if type(target) is str and target else 'unknown'
                self.assertEqual(r.origin,(code,match,ALL))
                self.assertEqual(item.take(WORK,args,13),Bound((),Origin()))

    def test_other_invocation_or_source(self):
        for key, value in zip(WORK._fields,('s2','t2',2,'r2',1,3)):
            other = WORK._replace(**{key:value})
            args = (self.a.holder,)
            self.assertEqual(self.slot().take(other,args,11),Bound((),Origin()))
            foreign = self.b._replace(work=other)
            self.assertEqual(ArgumentSlot(WORK,10,self.a,foreign,'order').take(WORK,args,11),
                             Bound((),Origin()))

    def test_missing_ambiguous_copy_and_malformed(self):
        for other in (None,self.a,Supplied(WORK,None),Holder()):
            slot = ArgumentSlot(WORK,10,self.a,other,'order')
            self.assertEqual(slot.take(WORK,(self.a.holder,),11),Bound((),Origin()))
        for args in ((),None,(Holder(),),[self.b.holder],(None,)):
            slot = self.slot()
            self.assertEqual(slot.take(WORK,args,11),Bound((),Origin()))
            self.assertEqual(slot.take(WORK,(self.a.holder,),12),Bound((),Origin()))

    def test_lifetime(self):
        for at in (9,10+LIMIT,True,None):
            self.assertEqual(self.slot().take(WORK,(self.a.holder,),at),Bound((),Origin()))
        slot = self.slot()
        slot.close()
        self.assertEqual(slot.take(WORK,(self.a.holder,),11),Bound((),Origin()))
        self.assertEqual(self.slot().take(WORK,(self.a.holder,),9+LIMIT).origin.source,'order')
