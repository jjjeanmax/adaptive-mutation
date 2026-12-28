"""Predeclared controls for the numeric single-owner experiment."""
import asyncio
import sqlite3
import unittest

import diagnostic290t as t


class Owner(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        row=next(z for z in t.s.load(t.a.OBS)[0]['rows'] if z['previous'])
        self.obs=t.d.inputs(row['previous']['observation'])
        self.q=self.obs.call
        self.clients,self.tasks,self.pending,self.start=await t.stream(self.db,self.obs)
        self.changes=self.db.total_changes
        self.setup=t.c.f.model()
        _,self.packet,self.record,_,_,_=t.seal(self.db,self.clients,self.tasks,
                                               self.pending,self.q,self.start,self.setup)
        self.state=t.make(self.record,self.packet,t.copy(self.db))

    async def asyncTearDown(self):
        if not self.clients[0].result.done():
            self.clients[0].result.set_result(1)
        await asyncio.gather(*self.tasks,return_exceptions=True)

    def verify(self,packet,gen):
        return t.live(self.state,packet,self.q,self.clients,self.tasks,gen,self.db,self.changes)

    async def test_cancelled(self):
        self.clients[0].result.cancel()
        self.assertIsNone(self.verify(self.packet,1))

    async def test_wrong_version(self):
        self.assertEqual(self.verify(self.packet,1),self.packet.value)
        self.assertIsNone(self.verify(self.packet,2))

    async def test_drop_fragment(self):
        with self.db:
            self.db.execute('DELETE FROM wanted')
        self.assertIsNone(self.verify(self.packet,1))

    async def test_mismatched_mirror(self):
        with self.db:
            self.db.execute('DELETE FROM done')
        with self.assertRaises(ValueError):
            t.make(self.record,self.packet,t.copy(self.db))

    async def test_frozen_parts(self):
        with self.assertRaises(TypeError):
            self.state.done[0]['0']=2

    async def test_incomplete(self):
        self.pending.parts[1].popitem()
        with self.assertRaises(ValueError):
            self.pending.finish(self.clients,self.q,self.start)

    async def test_revoke(self):
        self.state=t.revise(self.state)
        self.assertIsNone(self.verify(self.packet,1))
        self.assertIsNone(self.verify(self.state.decision,2))
        t.a.switch(self.db,self.clients)
        self.changes=self.db.total_changes
        self.assertIsNone(self.verify(self.packet,2))
        self.assertEqual(self.verify(self.state.decision,2),self.state.decision.value)
        self.assertEqual(t.copy(self.db),self.state.image)
        self.assertEqual(self.packet.first,self.state.decision.first)

    async def test_loss_of_current_generation(self):
        reply=t.WIRE.pack(b'token',1,0,1,1)
        with self.assertRaises(ValueError):
            t.prev.unpack(reply,('token',('a','b')),2,2)

    async def test_expiry(self):
        self.state=self.state._replace(decision=self.packet._replace(first=0))
        self.assertIsNone(self.verify(self.state.decision,1))

    async def test_unrelated_call(self):
        self.q=self.q._replace(token='other')
        self.assertIsNone(self.verify(self.packet,1))

    async def test_no_future(self):
        # Repeat preparation on exactly the same prefix before choosing a branch.
        again=t.make(self.record,self.packet,t.copy(self.db))
        future=t.revise(again)
        self.assertEqual(self.state,again)
        self.assertEqual(self.state.image,t.copy(self.db))
        self.assertNotEqual(future.image,self.state.image)
        self.assertEqual(self.verify(self.packet,1),self.packet.value)

    async def test_planned_no_neighbor_shortcut(self):
        unchanged=t.revise(self.state._replace(planned=True))
        self.assertIsNone(unchanged.decision.value.task)


if __name__=='__main__':
    unittest.main()
