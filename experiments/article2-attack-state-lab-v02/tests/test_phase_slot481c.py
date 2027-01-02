import asyncio
from random import Random
from threading import get_ident
import unittest
from unittest.mock import patch

import phase_slot481c as module
from phase_slot481c import ALPHABET, LoopService, ORDER


def profiles():
    return tuple({op:(1+i+slot*10,12+i+slot*10,30+i+slot*10)
                  for i,op in enumerate(sorted(ALPHABET))} for slot in (0,1))


class SlotTest(unittest.IsolatedAsyncioTestCase):
    async def test_order_and_receipts(self):
        rng=Random(481)
        p=profiles()
        with LoopService() as service:
            for first in (0,1):
                for op in sorted(ALPHABET):
                    order=rng.sample(ORDER,len(ORDER))
                    value=rng.randint(-200,200)
                    result,times=await service.run(first,op,value,p,order)
                    self.assertEqual(list(times),order)
                    self.assertEqual(result['winner'],first)
                    self.assertEqual(result['reader'],1-first)
                    self.assertEqual(result['values'],dict.fromkeys(ORDER,value))
                    self.assertEqual(result['masks'],dict(first=p[first][op][0],
                        local=p[1-first][op][0],local9=p[1-first][op][1],
                        local_joint=p[1-first][op][2]))
                    marks=[]
                    for step in order:
                        t=times[step]
                        marks.extend(t[key] for key in ('begin','take','issued','edge','committed'))
                        if step in ORDER[:2]:
                            self.assertEqual(t['take'],t['issued'])
                    self.assertEqual(marks,sorted(marks))
                    for slot,db in enumerate(service.journals):
                        rows=db.execute('SELECT step,worker,number FROM ledger').fetchall()
                        self.assertEqual(rows,[] if slot==first else [(order[-1],slot,value)])

    async def test_context_queue_and_control(self):
        active,origin=object(),object()
        t1=module._ACTIVE.set(active)
        t2=module._INITIAL.set(origin)
        original=module._estimate
        pop=asyncio.Queue.get
        seen=[]
        takes=[]
        async def watch(queue):
            token=await pop(queue)
            takes.append((queue,get_ident(),asyncio.current_task(),module._ACTIVE.get(),token))
            return token
        def lookup(field,op,take):
            seen.append((module.now(),op,module._ACTIVE.get(),module._INITIAL.get()))
            return original(field,op,take)
        try:
            p=profiles()
            with LoopService() as service, patch.object(module,'_estimate',lookup), \
                    patch.object(asyncio.Queue,'get',watch):
                _,times=await service.run(1,'L',0,p,ORDER)
            self.assertIs(module._ACTIVE.get(),active)
            self.assertIs(module._INITIAL.get(),origin)
            self.assertEqual(len(takes),12)
            self.assertEqual(len({t[0] for t in takes}),6)
            self.assertEqual(len({t[2] for t in takes}),12)
            self.assertEqual({t[1] for t in takes},{get_ident()})
            for a,b in zip(takes[::2],takes[1::2]):
                self.assertIs(a[0],b[0])
                self.assertEqual((a[3],b[3]),(p[1],p[0]))
                self.assertEqual(a[4],b[4])
            self.assertEqual(len(seen),4)
            for step,(when,op,local,initial) in zip(ORDER[2:],seen):
                self.assertLessEqual(times[step]['take'],when)
                self.assertLessEqual(when,times[step]['issued'])
                self.assertEqual((op,local,initial),('L',p[0],p[1]))
        finally:
            module._INITIAL.reset(t2)
            module._ACTIVE.reset(t1)

    async def test_same_masks_and_bad_receipt(self):
        profile=dict.fromkeys(ALPHABET,(1,1,1))
        with LoopService() as service:
            for first in (0,1):
                result,_=await service.run(first,'G',-5,[profile]*2,ORDER[::-1])
                self.assertEqual(result['reader'],1-first)
                self.assertEqual(result['masks'],dict.fromkeys(ORDER[2:],1))
            service.journals[1].execute('UPDATE identity SET slot=0')
            with self.assertRaises(RuntimeError):
                await service.run(0,'G',-5,[profile]*2,ORDER)

    async def test_invalid_inputs_and_concurrent_use(self):
        p=profiles()
        service=LoopService()
        with self.assertRaises(RuntimeError):
            await service.run(0,'G',1,p,ORDER)
        with service:
            for args in [(True,'G',1,p,ORDER),(2,'G',1,p,ORDER),(0,'Z',1,p,ORDER),
                         (0,'R',True,p,ORDER),(0,'L',1,p,ORDER[:-1]),
                         (0,'C',1,p[:1],ORDER),(0,'G',1,({},p[1]),ORDER)]:
                with self.assertRaises(ValueError):
                    await service.run(*args)
            for masks in [(0,1,1),(64,1,2),(1,True,3),(3,2)]:
                bad={**p[0],'O':masks}
                with self.assertRaises(ValueError):
                    await service.run(0,'G',1,(bad,p[1]),ORDER)
            a,b=await asyncio.gather(*(service.run(0,'G',1,p,ORDER) for _ in range(2)),
                                     return_exceptions=True)
            self.assertIsInstance(a,tuple)
            self.assertIsInstance(b,RuntimeError)
            await service.run(1,'J',1,p,ORDER)


if __name__=='__main__':
    unittest.main()
