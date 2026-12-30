"""Early receiver. Two lane ids, altered generation, ordinal and payload."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
if not __debug__:
    raise ValueError('enable assertions')
import live351c as h
import time
for k in range(2):
 q=h.get_context('spawn').RawArray(h.c.c_uint64,35)
 base=(2*7+1)*h.STRIDE
 seq=base+k*h.STRIDE
 c=h.Writer(q); r=h.Listener(q,seq,h.t.pack('<128H',*h.t.data(3,k)))
 try:
  for j in range(5):
   msg=h.t.packet(base,j,'C',h.t.data(3,k))
   assert r.get(seq+j,msg)==(0,0)
   v=bytearray(msg)
   if j<3:v[(0,4,120)[j]]^=1
   t=h.now()
   c.send(seq+j,(1,3),bytes(v))
   time.sleep(.002)
   x,a=r.get(seq+j,bytes(v))
   if j<3: assert (x,a)==(0,0)
   else:
    assert x==193 and t<=a<=h.now() and r.get(seq+j+1,msg)==(0,0)
    assert r.get(seq+j,msg[:-1]+bytes([msg[-1]^1]))==(0,0)
 finally:r.close()
print('listener ok',h.pins().keys())
