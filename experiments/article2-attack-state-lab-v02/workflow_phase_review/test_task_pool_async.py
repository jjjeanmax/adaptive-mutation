"""Artificial tasks, one local clock. No phase accuracy or intervention claims."""
import asyncio
from copy import deepcopy
import unittest

from . import task_pool as pool
from .task_pool_async import TaskRegistry
from .test_task_pool import KEY, fixture


def packet(key=KEY, *, exercise=False):
    obs = fixture()
    obs["key"] = key.copy()
    for channel in ("order", "use"):
        for record in obs[channel]:
            record["key"] = key.copy()
    answer = pool.estimate(obs, 1, 7, 10, exercise=exercise)
    msg = pool.seal(key, answer, 1, 8, 10)
    return msg, pool.decision_digest(msg)


class LocalPool(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now = 2
        self.registry = TaskRegistry(lambda:self.now)
        self.release = asyncio.Event()
        self.sibling_done = asyncio.Event()
        self.task = asyncio.create_task(self.release.wait())
        self.sibling = asyncio.create_task(self.sibling_done.wait())
        await asyncio.sleep(0)
        self.registry.register(KEY, self.task, 15)
        self.other = KEY[:2] + ["job-b","transaction-b",1,"slot-b",1]
        self.registry.register(self.other, self.sibling, 10)
        self.now = 9

    async def asyncTearDown(self):
        self.release.set()
        self.sibling_done.set()
        await asyncio.gather(self.task, self.sibling, return_exceptions=True)

    def verify(self, key, task, expected, expiry=None):
        answer = self.registry.check(*packet(key), key, task, 9)
        self.assertFalse(answer["automatic_defender_action_authorized"])
        self.assertEqual(answer["reason"], expected)
        self.assertEqual(answer["valid_until_ns"], expiry)
        self.assertEqual(answer["phases"], ["q0","q3"] if expiry else pool.ALL)
        return answer

    async def test_real_task_completion_while_peer_lives(self):
        self.verify(KEY, self.task, "same_task", 11)
        self.release.set()
        await self.task
        result = self.registry.check(*packet(), KEY, self.task, 9)
        self.assertEqual(result["phases"], pool.ALL)
        self.assertIsNone(result["valid_until_ns"])
        self.verify(self.other, self.sibling, "same_task", 10)

    async def test_queued_task_is_not_evidence_of_a_started_call(self):
        queued = asyncio.create_task(self.release.wait())
        key = KEY[:5]+["queued",1]
        self.now = 3
        self.registry.register(key, queued, 20)
        self.now = 9
        self.verify(key, queued, "unconfirmed_start")
        await asyncio.sleep(0)
        self.verify(key, queued, "same_task", 11)
        self.release.set()
        await queued

    async def test_pending_cancel_before_loop_executes_it(self):
        self.task.cancel()
        self.assertFalse(self.task.done())
        self.verify(KEY, self.task, "inactive_task")
        self.verify(self.other, self.sibling, "same_task", 10)

    async def test_foreign_object_or_version(self):
        for occupant in (None, self.sibling, object()):
            self.verify(KEY, occupant, "different_task")
        for i in range(len(KEY)):
            wrong = KEY.copy()
            wrong[i] = wrong[i]+1 if type(wrong[i]) is int else wrong[i]+"-other"
            self.verify(wrong, self.task, "different_task")
        self.verify(KEY, self.task, "same_task", 11)

    async def test_retirement_and_expiry(self):
        self.registry.retire(KEY)
        self.verify(KEY, self.task, "different_task")
        self.now = 10
        self.verify(self.other, self.sibling, "expired")
        with self.assertRaises(ValueError):
            self.registry.register(KEY, self.task, 20)

    async def test_replacement_isolated_from_late_completion_and_stale_retire(self):
        self.now = 2
        newer = KEY[:-1] + [2]
        next_task = asyncio.create_task(self.sibling_done.wait())
        self.registry.register(newer, next_task, 17)
        self.release.set()
        await self.task
        self.registry.retire(KEY)
        self.now = 9
        self.verify(KEY, next_task, "different_task")
        self.verify(newer, next_task, "same_task", 11)
        self.sibling_done.set()
        await next_task

    async def test_reused_key_cannot_remain_valid_after_conflict(self):
        with self.assertRaises(ValueError):
            self.registry.register(KEY, self.sibling, 17)
        self.verify(KEY, self.task, "different_task")
        self.verify(self.other, self.sibling, "same_task", 10)

    async def test_same_task_cannot_be_registered_twice_or_as_another_slot(self):
        with self.assertRaises(ValueError):
            self.registry.register(KEY[:-1]+[2], self.task, 17)
        with self.assertRaises(ValueError):
            self.registry.register(KEY[:5]+["third",1], self.task, 17)

    async def test_elapsed_during_check_and_inverted_clock(self):
        for stamps, end, reason in (((2,9,10),10,"expired"), ((2,9,11),15,"expired"),
                                    ((2,9,8),15,"invalid_input"), ((7,9),15,"late_registration")):
            with self.subTest(stamps=stamps):
                registry = TaskRegistry(iter(stamps).__next__)
                registry.register(KEY, self.task, end)
                result = registry.check(*packet(), KEY, self.task, 9)
                self.assertEqual(result["reason"], reason)
                self.assertEqual(result["phases"], pool.ALL)

    async def test_unmeasured_or_malformed_packet(self):
        msg, pin = packet()
        altered = deepcopy(msg)
        altered["answer"]["phases"] = ["q0"]
        for p, d, received in ((msg,pin,7), (msg,pin,10), (msg,pin,True), (altered,pin,9),
                               (*packet(exercise=True),9), (None,pin,9), (msg,None,9)):
            result = self.registry.check(p,d,KEY,self.task,received)
            self.assertEqual(result["phases"],pool.ALL)
            self.assertFalse(result["automatic_defender_action_authorized"])

    async def test_cancel_during_final_sample(self):
        samples = iter((2,9,10))

        def clock():
            at = next(samples)
            if at == 10:
                self.task.cancel()
            return at

        registry = TaskRegistry(clock)
        registry.register(KEY, self.task, 15)
        result = registry.check(*packet(), KEY, self.task, 9)
        self.assertEqual(result["checked_ns"], 10)
        self.assertEqual(result["reason"], "inactive_task")
        self.assertEqual(result["phases"], pool.ALL)

    async def test_valid_local_identity_does_not_replace_packet_binding(self):
        result = self.registry.check(*packet(self.other), KEY, self.task, 9)
        self.assertEqual(result["reason"], "not_current")
        self.assertEqual(result["phases"], pool.ALL)
        earlier = self.verify(KEY, self.task, "same_task", 11)
        self.assertEqual(earlier["checked_ns"], 9)
        self.now = 11
        self.verify(KEY, self.task, "expired")
        self.assertEqual(earlier["phases"], ["q0","q3"])

    async def test_foreign_loop(self):
        async def elsewhere():
            with self.assertRaises(ValueError):
                self.registry.register(KEY, self.task, 18)
            registry = TaskRegistry(lambda:2)
            with self.assertRaises(ValueError):
                registry.register(KEY, self.task, 18)
            return self.registry.check(*packet(), KEY, self.task, 9)

        result = await asyncio.to_thread(lambda:asyncio.run(elsewhere()))
        self.assertEqual(result["reason"], "foreign_loop")
        self.assertEqual(result["phases"], pool.ALL)
