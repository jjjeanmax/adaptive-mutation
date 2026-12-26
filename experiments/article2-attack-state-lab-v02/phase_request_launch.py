"""Direct local intake for a passive observer on a serialized query service."""
from ctypes import c_char_p, c_int, c_ubyte, POINTER
from struct import Struct

from phase_request_catalog import Catalog
from phase_request_sqlite_probe import FIELDS, PTR, U, WIDTH, integer


FRAME = Struct('!9Q')
Mirror = c_ubyte * (FRAME.size+81*WIDTH)


class Launch(Catalog):
    """Single asynchronous writer. Use a fresh mirror and generation cell per pair.

    Both sides keep the ctypes buffers alive until all requests have returned.
    The Python channel is private to the two processes. Reinitialise on failure.
    """

    def __init__(self, path, cell, mirror, *, executor):
        if type(mirror) is not Mirror:
            raise ValueError('bad mirror')
        super().__init__(path, cell, executor=executor)
        self.mirror = mirror
        buf = POINTER(c_ubyte)
        if executor:
            bind = self.lib.bind_mirror
            bind.argtypes, bind.restype = [buf], c_int
            self._launch = self.lib.launch
            self._launch.argtypes = [c_char_p,U,U,U,PTR,PTR]
            self._launch.restype = c_int
            if not bind(mirror):
                self.close()
                raise RuntimeError('mirror init')
        else:
            self._issue = self.lib.issue_bound
            self._issue.argtypes = [PTR,buf,c_char_p,U,U,c_char_p,U]
            self._issue.restype = U

    def publish_bound(self, packet, issued, masks):
        if (self.executor or self.closed or type(packet) is not bytes
                or type(masks) is not bytes or not integer(issued)):
            raise ValueError('bad publication')
        ready = self._issue(self.cell,self.mirror,packet,len(packet),issued,masks,len(masks))
        if not ready:
            raise ValueError('invalid envelope')
        return ready

    def launch(self, packet, epoch, arrived):
        if (not self.executor or self.closed or type(packet) is not bytes
                or not integer(epoch) or not integer(arrived)):
            raise ValueError('bad dispatch')
        if not self._launch(packet,len(packet),epoch,arrived,self.data,self.extra):
            raise ValueError('invalid dispatch')
        # The complete header was checked inside the service before any read.
        fields = FRAME.unpack_from(packet)
        width = fields[6]
        rows = [self.data[i:i+FIELDS] for i in range(0, width*FIELDS, FIELDS)]
        return fields, rows, self.extra[:3+3*width]
