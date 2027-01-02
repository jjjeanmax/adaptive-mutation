import asyncio
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest

from phase_scope473b import Scope


class ScopeTest(unittest.IsolatedAsyncioTestCase):
    async def test_empty_and_closed(self):
        seen=[]
        owner=Scope(seen.append)
        self.assertFalse(owner.retired)
        owner.close_group()
        self.assertEqual(seen,[owner])
        with self.assertRaises(RuntimeError):
            owner.close_group()
        with self.assertRaises(RuntimeError):
            owner.submit(None,None)

    async def test_cancel_after_start(self):
        started,release = Event(),Event()
        done = asyncio.Event()
        owner=Scope(lambda _:done.set())
        with ThreadPoolExecutor(1) as pool:
            try:
                work=owner.submit(pool,lambda:(started.set(),release.wait(3)))
                self.assertTrue(await asyncio.to_thread(started.wait,1))
                work.cancel()
                await asyncio.sleep(0)
                owner.close_group()
                self.assertFalse(owner.retired)
            finally:
                release.set()
            await asyncio.wait_for(done.wait(),1)
            self.assertTrue(owner.retired)

    async def test_children_and_failure(self):
        seen=[]
        owner=Scope(seen.append)
        with ThreadPoolExecutor(2) as pool:
            with self.assertRaises(ValueError):
                await owner.submit(pool,int,'bad')
            self.assertEqual(await owner.submit(pool,sum,[1,3]),4)
            self.assertEqual(seen,[])
            owner.close_group()
            await asyncio.sleep(0)
            self.assertEqual(seen,[owner])

    async def test_cancel_queued(self):
        done,release=asyncio.Event(),Event()
        owner=Scope(lambda _:done.set())
        with ThreadPoolExecutor(1) as pool:
            pool.submit(release.wait,2)
            reached=[]
            try:
                f=owner.submit(pool,reached.append,1)
                f.cancel()
                owner.close_group()
                await asyncio.wait_for(done.wait(),1)
                self.assertEqual(reached,[])
            finally:
                release.set()

    async def test_neighbor(self):
        seen=[]
        a,b=Scope(seen.append),Scope(seen.append)
        a.close_group()
        self.assertFalse(b.retired)
        b.close_group()
        self.assertEqual(seen,[a,b])
