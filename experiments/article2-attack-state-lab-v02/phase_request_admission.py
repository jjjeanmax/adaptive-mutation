"""One-way passive snapshots at intake plus the regular statement receipt.

Replicates the fixed 81-byte telemetry encoding. No external endpoint.
Early masks are provisional. A zero is a delivery miss, 63 a delivered
response containing all phases. The same producer and serialized group
invariants as phase_request_sqlite_probe apply.
"""
from ctypes import c_char_p, c_int

from phase_request_sqlite_probe import Native, U, PTR, FIELDS, WIDTH, group


class Admission(Native):
    def __init__(self, path, cell, *, executor):
        super().__init__(path, cell, executor=executor)
        fn = self.lib.read_packet
        fn.argtypes = [c_int,U,U,c_int,U,U,c_char_p,U,PTR,PTR]
        fn.restype = c_int
        self._packet = fn
        if executor:
            self._early = (U*(WIDTH+3))()

    def packet(self, mode, gen, first, n, opened, width, body):
        if (not self.executor or self.closed or type(mode) is not int or
                mode not in (0,1,2) or type(n) is not int or n not in (1,256)
                or type(body) is not bytes):
            raise ValueError('bad packet')
        group(gen, first, opened, width)
        if not self._packet(mode,gen,first,n,opened,width,body,len(body),
                            self.data,self._early):
            raise ValueError('invalid intake or stream')
        rows = [self.data[i:i+FIELDS] for i in range(0,width*FIELDS,FIELDS)]
        return rows, self._early[:width+3]
