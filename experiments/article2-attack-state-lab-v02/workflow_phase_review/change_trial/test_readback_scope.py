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

    def repeat(self, nonce, parts, **changes):
        self.f.now += 1
        record = self.fact(nonce, parts=parts)
        record['reply'].update(seq=self.f.now-15, local_ns=self.f.now-21)
        record['reply'].update(changes)
        return self.owner.recheck_owner('directory', nonce, record)

    def test_conflict_cannot_hide_a_bound_completion(self):
        key = self.owner.key
        self.reg.register((*key[:5],'other'),'op',lambda:1)
        response = self.owner.inspect_with_readback('directory','a',self.fact('a',parts=3))
        self.assertEqual(response['status'],'operation_conflict')
        self.assertIsNone(response['owner_phase'])
        self.assertEqual(self.repeat('b',2)['status'],'readback_ended')
        self.assertEqual(self.repeat('c',1)['status'],'readback_ended')
        self.assertEqual(self.owner.inspect()['status'],'operation_conflict')

    def test_foreign_or_unavailable_end_does_not_retire_task(self):
        for field, value in [('task','other'),('session','other'),('version',2),
                             ('operation','other'),('resource','file'),('nonce','other'),
                             ('arrived_ns',23)]:
            with self.subTest(field=field):
                self.setUp()
                key = self.owner.key
                self.reg.register((*key[:5],'other'),'op',lambda:1)
                end = self.fact('a',parts=3)
                (end if field=='arrived_ns' else end['reply'])[field] = value
                first = self.owner.inspect_with_readback('directory','a',end)
                self.assertEqual(first['status'],'operation_conflict')
                self.assertEqual(self.repeat('b',1)['owner_phase'],'q0')
                self.assertEqual(self.owner.inspect()['status'],'operation_conflict')

    def test_progress_cannot_go_back_or_resume_after_conflict(self):
        for shared in (False,True):
            for parts, changes in [(1,{}),(2,{'seq':8}),(2,{'seq':7}),(2,{'local_ns':1})]:
                with self.subTest(shared=shared, parts=parts, changes=changes):
                    self.setUp()
                    if shared:
                        key = self.owner.key
                        self.reg.register((*key[:5],'other'),'op',lambda:1)
                    self.owner.inspect_with_readback('directory','a',self.fact('a',parts=2))
                    for response in (self.repeat('b',parts,**changes), self.repeat('c',2)):
                        self.assertEqual(response['status'],'readback_conflict')
                        self.assertIsNone(response['owner_phase'])
                        self.assertFalse(response['automatic_defender_action_authorized'])
                    self.assertIsNone(self.owner.inspect()['owner_phase'])

    def test_equal_clock_and_same_progress_are_permitted_on_new_response(self):
        self.owner.inspect_with_readback('directory','a',self.fact('a',parts=1))
        self.assertEqual(self.repeat('b',1,local_ns=2)['owner_phase'],'q0')
        self.assertEqual(self.repeat('c',2,seq=14)['owner_phase'],'q0')

    def test_used_reference_cannot_supply_a_terminal_readback(self):
        response = self.owner.inspect_with_readback('directory','grant',self.fact('grant',parts=3))
        self.assertEqual(response['status'],'readback_stale_or_reused')
        self.assertEqual(self.repeat('b',1)['status'],'no_prior_check')
        self.assertEqual(self.owner.inspect_with_readback('directory','c',self.fact('c'))['owner_phase'],'q0')

    def test_progress_conflict_stays_with_its_operation(self):
        self.owner.inspect_with_readback('directory','a',self.fact('a',parts=2))
        self.assertEqual(self.repeat('b',1)['status'],'readback_conflict')
        self.f.now = 25
        self.owner.advance(['new-observation'], operation_id='new-op')
        self.assertEqual(self.owner.inspect()['status'],'unverified_execution')
        self.assertEqual(self.repeat('c',1)['status'],'no_prior_check')

    def test_repeated_direct_inspection_cannot_erase_regression(self):
        self.owner.inspect_with_readback('directory','a',self.fact('a',parts=2))
        self.f.now = 24
        other = self.fact('b',parts=1)
        other['reply'].update(seq=9,local_ns=3)
        self.assertEqual(self.owner.inspect_with_readback('directory','b',other)['status'],
                         'readback_conflict')
        self.assertEqual(self.repeat('c',2)['status'],'readback_conflict')

    def test_repeat_cannot_override_a_new_withdrawal(self):
        self.f.enroll(reviews=True, registry=OperationOwners())
        self.owner = self.f.owner
        self.owner.accept(self.f.row, self.f.receipt())
        self.f.now = 23
        self.assertEqual(self.owner.inspect_with_readback('directory','a',self.fact('a'))['owner_phase'],'q0')
        self.f.now = 24
        self.owner.observe_scope(**self.f.review(revoked=True))
        self.assertEqual(self.repeat('b',2)['status'],'unverified_mandate')

    def test_new_verification_cannot_override_the_mandate_deadline(self):
        self.owner.inspect_with_readback('directory','a',None)
        self.f.now=26
        self.assertEqual(self.owner.recheck_owner('directory','b',self.fact('b'))['status'],'expired')
