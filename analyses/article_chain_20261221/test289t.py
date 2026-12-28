"""Regression tests for the pinned 289T candidate, written after measurement."""
import asyncio
import sqlite3
import unittest

import diagnostic289t as t


class Candidate(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.db=sqlite3.connect(':memory:')
        self.addCleanup(self.db.close)
        self.initial=t.d.inputs(t.s.load(t.a.OBS)[0]['rows'][0]['observation'])
        self.q=self.initial.call
        self.clients,self.tasks,self.pending,self.start=await t.stream(self.db,self.initial)
        self.changes=self.db.total_changes
        self.packet=t.seal(self.db,self.clients,self.tasks,self.pending,self.q,
                           self.start,t.c.f.model())[1]

    async def asyncTearDown(self):
        if not self.clients[0].result.done():
            self.clients[0].result.set_result(1)
        await asyncio.gather(*self.tasks,return_exceptions=True)

    def verify(self,changes=None):
        return t.final(self.db,self.clients,self.tasks,self.q,self.packet,
                       self.changes if changes is None else changes)

    async def test_cancelled(self):
        self.clients[0].result.cancel()
        self.assertIsNone(self.verify())

    async def test_only_one_changed_generation(self):
        task=self.clients[1].scope.task
        with self.db:
            self.db.execute('UPDATE orders SET gen=gen+1 WHERE task=?',(task,))
        self.assertIsNone(self.verify(self.db.total_changes))

    async def test_packet_after_switch(self):
        self.assertEqual(self.verify(),self.packet.value)
        t.a.switch(self.db,self.clients)
        self.assertIsNone(self.verify(self.db.total_changes))

    async def test_missing_piece_after_seal(self):
        with self.db:
            self.db.execute('DELETE FROM done WHERE task=?',(self.clients[0].scope.task,))
        self.assertIsNone(self.verify())

    async def test_gap_during_delivery(self):
        self.pending.parts[1].popitem()
        with self.assertRaises(ValueError):
            self.pending.finish(self.clients,self.q,self.start)

    async def test_crossed_source(self):
        task=self.clients[1].scope.task
        g=t.d.Gather(self.clients,self.db.execute(t.d.SEAL))
        with self.assertRaises(ValueError):
            g.add(task,self.clients[0].scope.generation+1,0,'0',42)

    async def test_old_reply_is_not_accepted(self):
        frame=t.WIRE.pack(b'old',1,0,1,1)
        with self.assertRaises(ValueError):
            t.unpack(frame,('old',('a','b')),2,2)

    async def test_ambiguous_stays_ambiguous(self):
        frame=t.WIRE.pack(b'pending',1,-1,1,1)
        self.assertIsNone(t.unpack(frame,('pending',('a','b')),1,2)[2])


if __name__=='__main__':
    unittest.main()
