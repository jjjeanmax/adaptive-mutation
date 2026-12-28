"""Protocol and timing edge cases. Requires the offline extension."""
import unittest
from types import SimpleNamespace
import live277d as trial

module,_=trial.receiver()
Receiver=module.Receiver
wire=module.WIRE


class RecordTests(unittest.TestCase):
    def test_decoded_job(self):
        r=Receiver(10,clock=iter([10,11,12]).__next__)
        j=r.begin(11,1,1)
        message=wire.pack(b'PH01',11,1,1,8,7)
        self.assertEqual(r.receive(j,message),(10,11,12,8))
        with self.assertRaises(ValueError):
            r.receive(j,message)
        self.assertEqual(r.totals[8],1)

    def test_altered_fields(self):
        r=Receiver(clock=lambda:10)
        j=r.begin(1,1,3)
        ok=[b'PH01',1,1,3,2,7]
        for k,v in ((0,b'PH02'),(1,2),(2,2),(3,2),(4,0),(4,64),(5,11),(5,1)):
            fields=ok.copy()
            fields[k]=v
            with self.assertRaises(ValueError):
                r.receive(j,wire.pack(*fields))
        for bad in (None,b'',wire.pack(*ok)[:-1],bytearray(wire.pack(*ok))):
            with self.assertRaises(ValueError):
                r.receive(j,bad)
        with self.assertRaises(ValueError):
            r.receive(Receiver().begin(1,1,3),wire.pack(*ok))
        self.assertEqual(sum(r.totals),0)

    def test_first_and_next(self):
        r=Receiver(clock=iter(range(10,22)).__next__)
        obs=SimpleNamespace(continuation=lambda *a,**kw: SimpleNamespace(joint=8),broken=False)
        self.assertEqual(r.observe(r.begin(1,1,9),obs,(None,)*6,None),(10,11,12,13,8,8,False))
        self.assertEqual(r.observe(r.begin(2,2,14),None,None,None)[-3:],(63,63,True))
        self.assertEqual(sum(r.totals),2)

    def test_equal_and_expired(self):
        r=Receiver(clock=lambda:250000007)
        j=r.begin(1,1,7)
        self.assertEqual(r.receive(j,wire.pack(b'PH01',1,1,7,8,250000007)),
                         (250000007,250000007,250000007,63))

    def test_sequence(self):
        for args in ((1,1,-1),(1,1,1<<64),(0,1,1),(1,0,1),(True,1,1)):
            with self.assertRaises(ValueError):
                Receiver().begin(*args)


if __name__=='__main__':
    unittest.main()
