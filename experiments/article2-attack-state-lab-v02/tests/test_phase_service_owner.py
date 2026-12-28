import unittest

from phase_service_owner import reconcile, unique_line


class TestServiceOwner(unittest.TestCase):
    def test_multiple_or_absent(self):
        for states in ([], [(None,None)], [((),())], [((),None),((),())]):
            self.assertFalse(unique_line(states))

    def test_differing_histories(self):
        self.assertTrue(unique_line([((1,),None),((2,),None)]))
        self.assertTrue(unique_line([(None,(1,)),(None,(2,))]))

    def test_changed_line(self):
        self.assertFalse(unique_line([(None,(1,)),((1,),None)]))

    def test_different_owners_preserved(self):
        for states in ([((1,),None),(None,(1,))], [((1,),(2,))]):
            self.assertEqual(reconcile(states,1,16,63),(17,17))
            self.assertEqual(reconcile(states,63,16,16),(63,16))

    def test_unique(self):
        self.assertEqual(reconcile([(None,())],63,32,1),(32,32))

    def test_invalid(self):
        with self.assertRaises(ValueError):
            unique_line([((1,),)])
        for mask in (False,0,64,-1,1.0):
            with self.assertRaises(ValueError):
                reconcile([((),None)],1,mask,16)

    def test_union_never_excludes_when_ambiguous(self):
        for old in range(1,64):
            for new in range(1,64):
                x,y = reconcile([((),())],old,new,1)
                self.assertEqual(x,old|new)
                self.assertEqual(y,new if new==1 else x)
