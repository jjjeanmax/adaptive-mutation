"""One publication per generation, strict data shape and expiry checks."""
from os import environ
from time import perf_counter_ns as clock
import unittest

from phase_request_sample import Probe, flatten, split, WIDTH, MAX, U, UNKNOWN


class Wire(unittest.TestCase):
    def test_components(self):
        for i in range(1,64):
            values = (64-i, i, 63)
            a,b,c = values
            self.assertEqual(split(a | b<<6 | c<<12), values)
            self.assertEqual(flatten((values,)),bytes(values))
        self.assertEqual(split(UNKNOWN),(63,63,63))

    def test_reject(self):
        for item in (True, 1, 0, '0', -1, 4097, UNKNOWN+1, 64*75):
            with self.assertRaises(ValueError):
                split(item)
        for group in (None, (), ((),), ((1,1),), ((1,True,1),), ((1,64,1),),
                      ((2,0,1),), ([1,1,1],), ((1,1,1),)*(WIDTH+1)):
            with self.assertRaises(ValueError):
                flatten(group)

    def test_prevent_truncation(self):
        probe = object.__new__(Probe)
        probe.executor = probe.closed = False
        for g,f,o,i,w,p in ((1,1,1,2,1,b'xx'),(1,1,1,2,1,b'xxxx'),
                            (1,1,1,2,1,bytearray(3)),(1,MAX,1,2,2,b'xxx'*2),
                            (1,1,0,2,1,b'xxx'),(1,1,1,MAX+1,1,b'xxx'),
                            (True,1,1,2,1,b'xxx'),(2,1,1,1,False,b'')):
            with self.assertRaises(ValueError):
                probe.commit(g,f,o,i,w,p,triple=True)


@unittest.skipUnless(environ.get('LAB02_LOCAL_SAMPLE'), 'local Windows probe required')
class Atomic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = environ['LAB02_LOCAL_SAMPLE']
        cls.cell = (U*(WIDTH+6))()
        cls.reader = Probe(path, cls.cell, executor=True)
        cls.writer = Probe(path, cls.cell, executor=False)
        cls.last = 0

    @classmethod
    def tearDownClass(cls):
        cls.reader.close()
        cls.writer.close()

    def batch(self,payload,*,mode=4,triple=True,delay=0,invalid=None):
        cls = type(self)
        cls.last += 1
        gen, first, opened = cls.last, 2*cls.last, clock()-delay
        self.writer.commit(gen,first,opened,clock(),2,payload,triple=triple)
        if invalid is not None:
            self.cell[6] = invalid
        return [r[-2:] for r in self.reader.read(mode,gen,first,1,opened,0,bytes(2))]

    def test_atomic_and_malformed(self):
        data = bytes([1,8,32,63,63,63])
        x,y = self.batch(data)
        self.assertEqual(x,[1 | 8<<6 | 32<<12,1])
        self.assertEqual(y,[UNKNOWN,1])
        for bad in (0,7,128,4097,4096+64,1<<18 | UNKNOWN):
            self.assertEqual(self.batch(data,invalid=bad),[[UNKNOWN,0],[UNKNOWN,1]])

    def test_tag_and_expiry(self):
        data = bytes([2,4,8]*2)
        self.assertEqual(self.batch(data,mode=3),[[63,0]]*2)
        self.assertEqual(self.batch(data[:2],triple=False),[[UNKNOWN,0]]*2)
        self.assertEqual(self.batch(data,delay=251000000),[[UNKNOWN,0]]*2)
        self.assertEqual(self.batch(data[:2],mode=3,triple=False),[[2,1],[4,1]])

    def test_invalid_is_not_committed(self):
        old = tuple(self.cell)
        g = type(self).last + 1
        for bad in (0,64,255):
            with self.assertRaises(ValueError):
                self.writer.commit(g,g,clock(),clock(),1,bytes([1,bad,8]),triple=True)
            self.assertEqual(old,tuple(self.cell))
        self.batch(bytes([1,2,3]*2))
        with self.assertRaises(ValueError):
            self.writer.commit(g,g,clock(),clock(),1,bytes([1,2,3]),triple=True)


if __name__ == '__main__':
    unittest.main()
