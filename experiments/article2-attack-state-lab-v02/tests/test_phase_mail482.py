import threading
import unittest
from unittest.mock import patch

import phase_mail482 as module
from phase_mail482 import MailService, MODES


def ask(slot):
    return 409,lambda bit: {True:1,False:2,None:3}[bit]


class MailTest(unittest.TestCase):
    def test_delivery_paths_and_clocks(self):
        fields='reader value key reply mask ignored start take issued edge committed'.split()
        last=0
        with MailService() as svc:
            for first in (0,1,1,0):
                for mode in MODES:
                    calls=[]
                    def prepare(slot):
                        calls.append((module.now(),slot))
                        def finish(bit):
                            calls.append((module.now(),bit))
                            return 63 if bit is None else 1+int(bit)
                        return 409,finish
                    result=svc.run(first,99,(409,200),mode,'estimate',prepare)
                    reply=None if mode in ('lost','late') else first==1
                    self.assertEqual(set(result),set(fields))
                    self.assertEqual(result['reader'],1-first)
                    self.assertEqual(result['value'],99)
                    self.assertEqual(result['key'],409)
                    self.assertIs(result['reply'],reply)
                    self.assertEqual(result['mask'],63 if reply is None else 1+int(reply))
                    self.assertEqual(result['ignored'],3 if mode=='reorder' else 0)
                    self.assertEqual([x[1] for x in calls],[1-first,reply])
                    stamps=[last,result['start'],result['take'],calls[0][0],calls[1][0],
                            result['issued'],result['edge'],result['committed']]
                    self.assertEqual(sorted(stamps),stamps)
                    last=result['committed']
                    self.assertTrue(svc.requests.empty())
                    rows=[row for db in svc.journals for row in
                          db.execute('SELECT worker,number FROM ledger WHERE generation=?',
                                     (svc.generation,))]
                    self.assertEqual(rows,[(1-first,99)])
        self.assertFalse(svc.producer.is_alive())

    def test_controls_and_no_question(self):
        def forbidden(slot):
            self.fail('unexpected preparation')
        with MailService() as svc, patch.object(module,'_produce',side_effect=AssertionError) as send:
            for mode in MODES:
                for method in ('open','copy'):
                    d=svc.run(0,81,(200,401),mode,method,forbidden)
                    self.assertEqual(d['take'],d['issued'])
                    self.assertEqual(d['ignored'],0)
                    self.assertEqual((d['key'],d['mask'],d['reply']),(None,None,None))
                d=svc.run(1,8,(None,409),mode,'estimate',lambda slot:(None,lambda bit:7))
                self.assertEqual((d['key'],d['reply'],d['mask'],d['ignored']),(None,None,7,0))
            send.assert_not_called()

    def test_actual_thread_and_late_mail(self):
        owner=threading.get_ident()
        produced=[]
        original=module._produce
        def watch(address,key,records,mode,outbox,release):
            if release is not None:
                self.assertTrue(release.wait(5))
            produced.append((threading.get_ident(),address,mode,module.now(),outbox))
            return original(address,key,records,mode,outbox,release)
        with MailService() as svc, patch.object(module,'_produce',watch):
            for mode in ('late','clean','late','lost','reorder','clean'):
                def prepare(slot):
                    self.assertEqual(threading.get_ident(),owner)
                    return ask(slot)
                previous=409 if mode=='late' else 200
                d=svc.run(1,122,(previous,409),mode,'estimate',prepare)
                self.assertIs(d['reply'],False if mode in ('clean','reorder') else None)
                tid,addr,observed,when,outbox=produced[-1]
                self.assertEqual((tid,addr,observed),(svc.producer.ident,(0,svc.generation,svc.indices[0]),mode))
                self.assertNotEqual(tid,owner)
                self.assertTrue(outbox.empty())
                if mode=='late':
                    self.assertLessEqual(d['committed'],when)
                else:
                    self.assertLessEqual(d['take'],when)
                    self.assertLessEqual(when,d['issued'])
            self.assertEqual(len({x[-1] for x in produced}),len(produced))

    def test_binding_of_each_address_component(self):
        records={(0,7,11):409}
        out=module.SimpleQueue()
        module._produce((0,7,11),409,records,'reorder',out,None)
        observed=[out.get_nowait() for _ in range(4)]
        self.assertEqual(observed,[((0,6,11),False),((1,7,11),False),
                                   ((0,7,10),False),((0,7,11),True)])
        for item in observed[:-1]:
            out.put(item)
            out.put(module._DONE)
            self.assertEqual(module._receive(out,(0,7,11)),(None,1))
        out.put(observed[-1])
        out.put(observed[-1])
        out.put(module._DONE)
        with self.assertRaises(RuntimeError):
            module._receive(out,(0,7,11))

    def test_reader_independent_of_bit_or_mask(self):
        def prepare(slot):
            return 409,lambda bit:17
        with MailService() as svc:
            for first in (1,0):
                d=svc.run(first,17,(409,409),'clean','estimate',prepare)
                self.assertEqual((d['mask'],d['reader']),(17,1-first))
            svc.journals[1].execute('UPDATE identity SET slot=0')
            with self.assertRaises(RuntimeError):
                svc.run(0,42,(409,409),'clean','estimate',prepare)

    def test_input_guards_and_recovery(self):
        svc=MailService()
        with self.assertRaises(RuntimeError):
            svc.run(0,7,(200,401),'clean','estimate',ask)
        with svc:
            for args in [(True,1,(200,401),'clean','estimate'),(2,7,(200,200),'clean','estimate'),
                         (0,0,(200,200),'lost','open'),(0,1,(409,True),'lost','estimate'),
                         (0,1,(409,),'clean','open'),(0,1,(200,None),'late','estimate'),
                         (0,1,(200,409),'unknown','estimate'),(1,1,(200,409),'lost','bad')]:
                with self.assertRaises(ValueError):
                    svc.run(*args,ask)
            for mask in [True,0,64]:
                with self.assertRaises(ValueError):
                    svc.run(1,9,(200,409),'late','estimate',lambda slot:(409,lambda b:mask))
            d=svc.run(1,19,(409,None),'clean','estimate',ask)
            self.assertEqual((d['value'],d['reply'],d['mask']),(19,True,1))


if __name__=='__main__':
    unittest.main()
