"""Synthetic checks of direct owner confirmation on an independently registered scope."""
import unittest
from . import test_mandate_refresh as fixtures
from ..task_ownership import OperationOwners


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.MandateRefreshTests()
        self.reg = OperationOwners()
        self.f.enroll(registry=self.reg)
        self.owner = self.f.owner
        self.owner.accept(self.f.row,self.f.receipt())
        self.f.now = 23

    def fact(self, nonce, kind='directory', parts=1):
        key = self.owner.key
        request = dict(op='inspect',session=key[1],task=key[5],nonce=nonce)
        return dict(request=request,reply=dict(request,operation='op',resource=kind,version=1,
                                               parts=parts,seq=8,local_ns=2),
                    sent_ns=self.f.now-1,arrived_ns=self.f.now-1)

    def test_conflicting_resource_cannot_confirm_routine_registration(self):
        result = self.owner.inspect_with_readback('file','x',self.fact('x','file'))
        self.assertEqual(result['status'],'resource_conflict')
        self.assertIsNone(result['owner_phase'])

    def test_retry_rejects_reuse_and_can_only_confirm_one_check(self):
        key = self.owner.key
        self.reg.register((*key[:5],'other'),'op',lambda:1)
        self.assertEqual(self.owner.recheck_owner('directory','a',self.fact('a'))['status'],'no_prior_check')
        self.owner.inspect_with_readback('directory','a',None)
        self.f.now = 24
        self.assertEqual(self.owner.recheck_owner('directory','a',self.fact('a'))['status'],
                         'readback_stale_or_reused')
        self.f.now = 25
        self.assertEqual(self.owner.recheck_owner('directory','b',self.fact('b'))['owner_phase'],'q0')
        self.assertEqual(self.owner.inspect()['status'],'operation_conflict')

    def test_completion_cannot_be_undone_by_an_old_reply(self):
        response = self.owner.inspect_with_readback('directory','a',self.fact('a',parts=3))
        self.assertEqual(response['status'],'readback_ended')
        self.f.now=24
        self.assertEqual(self.owner.recheck_owner('directory','b',self.fact('b'))['status'],'readback_ended')

    def test_new_verification_cannot_override_the_mandate_deadline(self):
        self.owner.inspect_with_readback('directory','a',None)
        self.f.now=26
        self.assertEqual(self.owner.recheck_owner('directory','b',self.fact('b'))['status'],'expired')
