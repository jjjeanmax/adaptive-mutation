import asyncio
import unittest
from contextvars import ContextVar

from phase_request_waiter import Estimate, Waiter
from test_phase_request_anonymous import Model


class WaiterTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.w = Waiter(Model(), prepare=True)

    async def waiting(self):
        posted = asyncio.Queue()
        async def caller():
            reply = self.w.accept('GET','C')
            posted.put_nowait(reply)
            return await reply
        task = asyncio.create_task(caller())
        self.w.register(task)
        return task, await posted.get()

    async def test_real_waiter(self):
        task, reply = await self.waiting()
        est = self.w.inspect(reply,'GET','C')
        self.assertEqual(est, Estimate(task,0,1))
        self.w.deliver(reply,est,71,status=200)
        self.assertEqual(await task,71)
        self.w.close(task)
        with self.assertRaises(ValueError):
            self.w.register(task)

    async def test_delegation(self):
        posted = asyncio.Queue()
        async def other(reply):
            return await reply
        async def parent():
            reply = self.w.accept('GET','C')
            posted.put_nowait(reply)
            return await asyncio.create_task(other(reply))
        task = asyncio.create_task(parent())
        self.w.register(task)
        reply = await posted.get()
        await asyncio.sleep(0)
        self.assertIsNone(self.w.inspect(reply,'GET','C'))
        self.w.discard(reply)
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.w.close(task)

    async def test_cancel_before_or_after_inspect(self):
        for early in (True,False):
            task, reply = await self.waiting()
            if early:
                task.cancel()
                self.assertIsNone(self.w.inspect(reply,'GET','C'))
            else:
                result = self.w.inspect(reply,'GET','C')
                task.cancel()
                with self.assertRaises(ValueError):
                    self.w.deliver(reply,result,33)
            self.w.discard(reply)
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.w.close(task)

    async def test_reject_shared(self):
        task, reply = await self.waiting()
        async def another():
            return await reply
        second = asyncio.create_task(another())
        await asyncio.sleep(0)
        self.assertIsNone(self.w.inspect(reply,'GET','C'))
        self.w.discard(reply)
        await asyncio.gather(task,second,return_exceptions=True)

    async def test_stale_descriptor(self):
        task, reply = await self.waiting()
        self.assertIsNone(self.w.inspect(reply,'GET','D'))
        self.assertIsNone(self.w.inspect(reply,'GET','C'))
        self.w.discard(reply)
        await asyncio.gather(task,return_exceptions=True)

    async def test_replay_and_substitution(self):
        a,b = await self.waiting()
        c,d = await self.waiting()
        y = self.w.inspect(d,'GET','C')
        x = self.w.inspect(b,'GET','C')
        for bad in [y,Estimate(a,0,1),None]:
            with self.assertRaises(ValueError):
                self.w.deliver(b,bad,3)
        self.assertIsNone(self.w.inspect(b,'GET','C'))
        self.assertIs(x.task,a)
        self.assertIs(y.task,c)
        self.w.deliver(d,y,'second')
        self.w.deliver(b,x,'first')
        self.assertEqual(await asyncio.gather(a,c),['first','second'])
        self.assertIsNone(self.w.inspect(d,'GET','C'))
        with self.assertRaises(ValueError):
            self.w.deliver(b,x,3)

    async def test_no_inheritance(self):
        owner = ContextVar('owner')
        task = asyncio.current_task()
        owner.set(task)
        self.w.register(task)
        async def child():
            self.assertIs(owner.get(),task)
            with self.assertRaises(ValueError):
                self.w.accept('GET','D')
        await asyncio.create_task(child())
        self.w.close(task)
        with self.assertRaises(ValueError):
            self.w.register(task)

    async def test_unobserved_gap_and_status_loss(self):
        for prepare in (False,True):
            w = Waiter(Model(),prepare=prepare)
            queue = asyncio.Queue()
            async def client():
                for early in (False,True,False,True):
                    f = w.accept('GET','C',early=early)
                    queue.put_nowait(f)
                    await f
            t = asyncio.create_task(client())
            w.register(t)
            masks = []
            for intake in (True,False,False,True):
                f = await queue.get()
                est = w.inspect(f,'GET','C',intake=intake)
                masks.append(est.mask)
                w.deliver(f,est,34)
            self.assertEqual(masks,[1,2,None,32])
            await t
            w.close(t)

    async def test_unstarted_or_busy(self):
        task = asyncio.current_task()
        self.w.register(task)
        reply = self.w.accept('GET','G')
        with self.assertRaises(ValueError):
            self.w.close(task)
        with self.assertRaises(ValueError):
            self.w.accept('GET','G')
        self.assertIsNone(self.w.inspect(reply,'GET','G'))
        self.w.discard(reply)
        self.w.close(task)

    async def test_missing_and_invalid_types(self):
        self.w.register(asyncio.current_task())
        for op in ('O',None,1,'bad'):
            with self.assertRaises(ValueError):
                self.w.accept('GET',op)
        self.assertIsNone(self.w.inspect(asyncio.Future(),'GET','C'))
        task,reply = await self.waiting()
        est = self.w.inspect(reply,'GET','C')
        with self.assertRaises(ValueError):
            self.w.deliver(reply,est,42,status=True)
        self.w.deliver(reply,est,42,status=200)
        self.assertEqual(await task,42)
