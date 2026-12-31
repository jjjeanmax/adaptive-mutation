import asyncio
import unittest

from phase_enrolment414 import Enrolment, ALL, evidence, sensitivity


class Fake:
    initial = 0

    def predict(self,state,col):
        return 1, 1<<state, 0

    def advance(self,state,col,code):
        return state+1


class ProbeTest(unittest.TestCase):
    def test_corner(self):
        def fn(x):
            if x[8]!=x[9] and x[6]!=x[7]:
                return x[0],x[1]
            return x[1],x[4]
        self.assertEqual(evidence(sensitivity(fn,0),sensitivity(fn,1)),(8,9))
        # Nonlinear alternative deliberately invisible to both probes.
        self.assertEqual(fn((1,0,1,1,1,0,1,0,1,0)),(1,0))

    def test_unknown(self):
        self.assertEqual(sensitivity(lambda x:0,1),ALL)
        self.assertEqual(evidence(2,32),(ALL,ALL))
        with self.assertRaises(ValueError):
            evidence(0,32)
        with self.assertRaises(ValueError):
            sensitivity(lambda x:0,2)


class IntakeTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.r = Enrolment(Fake())

    async def test_unregistered(self):
        with self.assertRaises(ValueError):
            self.r.publish('GET','G')

    async def test_parallel(self):
        q = asyncio.Queue()
        async def caller():
            for n in range(2):
                ticket,raw,phase = self.r.publish('GET','G')
                self.assertEqual(phase,1<<n)
                with self.assertRaises(ValueError):
                    self.r.publish('GET','G')
                with self.assertRaises(ValueError):
                    self.r.acknowledge(ticket,200)
                with self.assertRaises(ValueError):
                    self.r.inspect(ticket,'GET','G')
                q.put_nowait(ticket)
                self.assertIs(await ticket,asyncio.current_task())
                self.r.acknowledge(ticket,200)
        tasks = [asyncio.create_task(caller()) for _ in range(2)]
        tokens = [self.r.register(i,t) for i,t in enumerate(tasks)]
        for n in range(2):
            a,b = await q.get(),await q.get()
            for item in (b,a):
                with self.assertRaises(ValueError):
                    self.r.inspect(item,'GET','D')
                token,raw,mask = self.r.inspect(item,'GET','G')
                with self.assertRaises(ValueError):
                    self.r.acknowledge(item,200)
                self.r.deliver(item,'GET','G',token.owner)
                with self.assertRaises(ValueError):
                    self.r.deliver(item,'GET','G',token.owner)
        await asyncio.gather(*tasks)
        for i,t in enumerate(tokens):
            self.r.retire(i,t)
        self.assertFalse(self.r.pending)

    async def test_deferred(self):
        done = asyncio.Event()
        async def root():
            return self.r.spawn(done.wait)
        parent = asyncio.create_task(root())
        t = self.r.register(1,parent)
        child = await parent
        await asyncio.sleep(0)
        self.assertIsNotNone(t.root_ns)
        self.assertIsNone(t.closed_ns)
        with self.assertRaises(ValueError):
            self.r.retire(1,t)
        done.set()
        await child
        await asyncio.sleep(0)
        self.r.retire(1,t)
        new = asyncio.create_task(asyncio.sleep(0))
        newer = self.r.register(1,new)
        with self.assertRaises(ValueError):
            self.r.retire(1,t)
        await new
        await asyncio.sleep(0)
        self.r.retire(1,newer)

    async def test_cancelled(self):
        parent = asyncio.create_task(asyncio.sleep(1))
        g = self.r.register(0,parent)
        parent.cancel()
        await asyncio.gather(parent,return_exceptions=True)
        self.assertTrue(g.invalid)
        self.assertIsNone(g.closed_ns)
        with self.assertRaises(ValueError):
            self.r.retire(0,g)

    async def test_overlapping(self):
        parent = asyncio.create_task(asyncio.sleep(0))
        self.r.register(0,parent)
        for n in (0,1):
            with self.assertRaises(ValueError):
                self.r.register(n,parent)
        await parent

    async def test_failed(self):
        async def broken():
            raise ValueError('failed')
        parent = asyncio.create_task(broken())
        g = self.r.register(0,parent)
        await asyncio.gather(parent,return_exceptions=True)
        self.assertTrue(g.invalid)
        self.assertIsNone(g.closed_ns)
