"""Local-only passive probe for four matched in-memory reads, Windows x64."""
from ctypes import CDLL, POINTER, c_uint64, c_int, c_char_p, sizeof, c_void_p
from pathlib import Path
from time import perf_counter_ns as clock

WIDTH, FIELDS = 4096, 13
U, PTR = c_uint64, POINTER(c_uint64)
MAX = (1 << 64)-1


def integer(v):
    return type(v) is int and 0 <= v <= MAX


def group(gen, first, opened, count):
    if not (all(map(integer, (gen, first, opened, count))) and gen and first and
            0 < opened <= clock() and 1 <= count <= WIDTH and first+count-1 <= MAX):
        raise ValueError('bad invocation')


class Native:
    """One serialized writer and one reader. Allocate a fresh cell per run."""
    def __init__(self, path, cell, *, executor):
        if (type(cell) is not U*(WIDTH+6) or sizeof(c_void_p)!=8 or
                type(executor) is not bool or not Path(path).is_absolute()):
            raise ValueError('wrong memory or platform')
        self.cell = cell
        lib = self.lib = CDLL(str(path))
        lib.read_ns.argtypes, lib.read_ns.restype = [], U
        lib.init_probe.argtypes, lib.init_probe.restype = [PTR], c_int
        lib.finish_probe.argtypes, lib.finish_probe.restype = [], None
        lib.publish_answers.argtypes = [PTR,U,U,U,U,U,c_char_p]
        lib.publish_answers.restype = U
        lib.read_values.argtypes = [c_int,U,U,c_int,U,U,U,c_char_p,PTR]
        lib.read_values.restype = c_int
        if not clock() <= lib.read_ns() <= clock():
            raise RuntimeError('unsynchronized clocks')
        self.executor = executor
        self.closed = False
        if executor:
            self.data = (U*(FIELDS*WIDTH))()
            if not lib.init_probe(cell):
                raise RuntimeError('probe setup failed')

    def close(self):
        if self.executor and not self.closed:
            self.lib.finish_probe()
        self.closed = True

    def publish(self, gen, first, opened, issued, masks):
        if (self.executor or self.closed or type(masks) is not tuple or
                not integer(issued) or any(type(m) is not int or not 1<=m<=63 for m in masks)):
            raise ValueError('bad result')
        group(gen, first, opened, len(masks))
        ready = self.lib.publish_answers(self.cell,gen,first,opened,issued,len(masks),bytes(masks))
        if not ready:
            raise ValueError('invalid issue time or generation')
        return ready

    def read(self, mode, gen, first, n, opened, issued, payload):
        if (not self.executor or self.closed or type(payload) is not bytes or
                not integer(mode) or mode>3 or not integer(n) or n not in (1,256)
                or not integer(issued)):
            raise ValueError('bad read')
        group(gen, first, opened, len(payload))
        if not self.lib.read_values(mode,gen,first,n,opened,issued,len(payload),payload,self.data):
            raise ValueError('read rejected')
        return [self.data[i:i+FIELDS] for i in range(0,len(payload)*FIELDS,FIELDS)]
