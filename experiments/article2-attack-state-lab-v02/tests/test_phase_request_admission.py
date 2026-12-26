"""Passive packet validation and lifetime of the two observations."""
import os
from struct import Struct
from time import perf_counter_ns as clock
import unittest

from phase_request_admission import Admission, WIDTH, U

FIELD = Struct('!32s32sQQB')
FIRST = FIELD.pack(b'a'*32,b'c'*32,0,(1<<64)-1,0)
SECOND = FIELD.pack(b'1'*32,b'2'*32,0,0,2)
BODY = FIRST + SECOND


class Boundary(unittest.TestCase):
    def test_validate_python_values_before_c_conversion(self):
        reader = object.__new__(Admission)
        reader.executor,reader.closed = True,False
        for mode,gen,first,n,width,body in (
                (True,1,1,1,2,BODY),(3,1,1,1,2,BODY),(1,True,1,1,2,BODY),
                (1,1,1<<64,1,2,BODY),(1,1,1,True,2,BODY),(1,1,1,1,0,BODY),
                (1,1,1,1,WIDTH+1,BODY),(1,1,1,1,2,bytearray(BODY))):
            with self.assertRaises(ValueError):
                reader.packet(mode,gen,first,n,clock(),width,body)


@unittest.skipUnless(os.environ.get('LAB02_LOCAL_ADMISSION'), 'local Windows probe required')
class Live(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = os.environ['LAB02_LOCAL_ADMISSION']
        cls.cell = (U*(WIDTH+6))()
        cls.reader = Admission(path,cls.cell,executor=True)
        cls.writer = Admission(path,cls.cell,executor=False)
        cls.gen = 0

    @classmethod
    def tearDownClass(cls):
        cls.reader.close()
        cls.writer.close()

    def dispatch(self,mode=2,publish=True,delay=0,shift=0,body=BODY,other_width=False):
        cls = type(self)
        cls.gen += 1
        g,f,o = cls.gen,2*cls.gen,clock()-delay
        if publish:
            self.writer.publish(g,f+shift,o,clock(),(8,) if other_width else (8,63))
        rows,early = self.reader.packet(mode,g,f,1,o,2,body)
        self.assertTrue(o<=early[0]<=rows[0][1])
        if mode==2:
            self.assertTrue(early[0]<=early[1]<=early[2]<=rows[0][1])
        else:
            self.assertEqual(early[1:3],[0,0])
        return early[3:], [x[-2:] for x in rows]

    def test_early_then_live(self):
        self.assertEqual(self.dispatch(),([8,63],[[8,1],[63,1]]))
        self.assertEqual(self.dispatch(mode=1),([0,0],[[8,1],[63,1]]))
        self.assertEqual(self.dispatch(mode=0,publish=False),([0,0],[[0,0],[0,0]]))

    def test_expired_predictions_never_used(self):
        self.assertEqual(self.dispatch(delay=300000000),([0,0],[[63,0],[63,0]]))

    def test_missing_stale_and_wrong_bindings(self):
        for opts in ({'shift':1},{'publish':False},{'other_width':True}):
            self.assertEqual(self.dispatch(**opts),([0,0],[[63,0],[63,0]]))

    def test_bad_field_never_accepts_any_position(self):
        for pos,value in ((0,0),(32,65),(80,3),(81,255),(145,1),(160,1)):
            with self.assertRaises(ValueError):
                self.dispatch(body=BODY[:pos]+bytes([value])+BODY[pos+1:])
        for body in (BODY[:-1],BODY+bytes(1),FIRST):
            with self.assertRaises(ValueError):
                self.dispatch(body=body)
        self.assertEqual(self.dispatch(body=FIRST[:-1]+bytes([1])+SECOND)[0],[8,63])

    def test_previous_delivery_cannot_be_replayed(self):
        self.dispatch()
        with self.assertRaises(ValueError):
            self.reader.packet(2,self.gen,2*self.gen,1,clock(),2,BODY)


if __name__ == '__main__':
    unittest.main()
