"""Only synthetic local messages. No timer run or private archive required."""
from tempfile import TemporaryFile
import unittest
from unittest.mock import patch

import live219 as s


class Channel:
    def __init__(self,*messages):
        self.items = list(messages)

    def recv_bytes(self,size):
        data = self.items.pop(0)
        if len(data)>size:
            raise ValueError('oversize')
        return data

    def poll(self,timeout):
        return bool(self.items)


class ReceiverTests(unittest.TestCase):
    def setUp(self):
        self.spec = 7,s.REV,5,s.ARMS.index('hint'),0,1
        self.entry = s.ENTRY.pack(*self.spec,10,20)
        self.ready = s.READY.pack(*self.spec,10,20,27,42)
        self.packet = s.KEY.pack(*self.spec)+b'\x08'
        self.body = s.m.BODY.pack(*range(1,257))
        self.ledger = [[0,0] for _ in range(64)]

    def test_numeric_body(self):
        with TemporaryFile('w+b') as f:
            s.populate(f)
            for offset,n in [(0,2),(120,3),(s.m.COUNT-1,1)]:
                data = s.fetch(f,offset,n)
                self.assertEqual(len(data),n*1024)
                for k in range(n):
                    origin = offset+k+1
                    self.assertEqual(s.m.BODY.unpack_from(data,1024*k),
                                     tuple(range(origin,origin+256)))

    def test_scope_and_offset(self):
        for i in range(len(self.spec)):
            changed = list(self.spec)
            changed[i] += 1
            with self.assertRaises(ValueError):
                s.forecast(self.packet,tuple(changed))
            for data,fmt in [(self.entry,s.ENTRY),(self.ready,s.READY)]:
                with self.assertRaises(ValueError):
                    s.binding(data,tuple(changed),fmt)

    def test_corrupt_or_duplicate(self):
        for bad in (b'',self.packet[:-1],self.packet+self.packet,
                    self.packet[:-1]+b'\x00',self.packet[:-1]+b'\x40'):
            with self.assertRaises(ValueError):
                s.forecast(bad,self.spec)
        with self.assertRaises(ValueError):
            s.binding(s.READY.pack(*self.spec,10,20,19,42),self.spec,s.READY)
        source = Channel(self.entry,self.entry,self.ready,self.body)
        with patch.object(s,'race',return_value=1), self.assertRaises(ValueError):
            s.receive(source,Channel(self.packet),self.spec,self.ledger)
        self.assertFalse(any(b[0] for b in self.ledger))

    def test_only_forecast_ready(self):
        for code in (1,2,3):
            source = Channel(self.entry,self.ready,self.body)
            inbox = Channel(self.packet)
            ready = [pipe for i,pipe in enumerate([inbox,source]) if code & (1<<i)]
            with patch.object(s,'wait',return_value=ready), patch.object(
                    s,'now',side_effect=[30,34,35,48,50,51,55]):
                stamps,event,ok,used,echo = s.receive(source,inbox,self.spec,self.ledger)
            self.assertEqual((event,ok,used,echo),
                             (code,int(code==1),bytes([8 if code==1 else 63]),self.packet))
            self.assertEqual(stamps[-3:],(50,51,55))
            self.assertFalse(source.items or inbox.items)
        self.assertEqual(self.ledger[8],[1,32896])
        self.assertEqual(self.ledger[63],[2,65792])

    def test_expires_at_actual_use(self):
        source = Channel(self.entry,self.ready,self.body)
        with patch.object(s,'race',return_value=1), patch.object(
                s,'now',side_effect=[30,34,35,48,50,s.LIMIT+10,s.LIMIT+40]):
            _,_,ok,used,_ = s.receive(source,Channel(self.packet),self.spec,self.ledger)
        self.assertFalse(ok)
        self.assertEqual(used,bytes([63]))
        self.assertEqual(self.ledger[63],[1,32896])
        self.assertEqual(self.ledger[8],[0,0])

    def test_wrong_ready_header(self):
        source = Channel(self.entry,s.READY.pack(*self.spec,10,21,27,42),self.body)
        with patch.object(s,'race',return_value=1),self.assertRaises(ValueError):
            s.receive(source,Channel(self.packet),self.spec,self.ledger)
        self.assertEqual(source.items,[self.body])
        self.assertFalse(any(b[0] for b in self.ledger))
