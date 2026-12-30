"""Two exact phase masks per trusted serial stream. No timestamps enter the trie."""
import ctypes as c
from pathlib import Path
from weakref import finalize

import phase_request_marginal as m
from phase_request_pooled import _check_status, _index

UINT = c.c_uint32
_History = UINT * m.DEPTH


class Trie:
    def __init__(self, path, first, second):
        # The C index has reusable scratch. Keep the GIL for every query.
        if (m.DEPTH,m.SUPPORT,m.ALL,len(m.OPS)) != (32,12,63,8):
            raise ValueError('incompatible training rule')
        records = bytearray()
        for source, cohort in enumerate((first,second)):
            for line in cohort:
                for j,(op, status, label) in enumerate(line):
                    _check_status(status)
                    if type(label) is not int or not 0 <= label < 6:
                        raise ValueError('invalid phase')
                    records.extend((_index(op), int(status == 200), 6*source+label, int(j==0)))
        if len(records) > 16000000:
            raise ValueError('too many training positions')
        lib = c.PyDLL(str(Path(path).resolve(strict=True)))
        build = lib.projection_build
        build.argtypes,build.restype = [c.c_char_p,UINT],c.c_void_p
        free = lib.projection_free
        free.argtypes,free.restype = [c.c_void_p],None
        count = lib.projection_nodes
        count.argtypes,count.restype = [c.c_void_p],UINT
        get = lib.projection_get
        get.argtypes,get.restype = [c.c_void_p,UINT,c.POINTER(UINT),UINT],UINT
        self._get = get
        self._index = build(bytes(records),len(records)//4)
        if not self._index:
            raise MemoryError('cannot build history index')
        self._release = finalize(self,free,self._index)
        self.nodes = count(self._index)

    def stream(self):
        return Stream(self)


class Stream:
    def __init__(self, model):
        self._model = model
        self._buffer = _History()
        self._history = (m.START,)
        self._pending = None

    def issue(self, method, op):
        if self._pending is not None:
            raise ValueError('previous request still pending')
        group = m.choices(method, op)
        size = len(self._history)
        self._buffer[:size] = self._history
        pair = self._model._get(self._model._index, group, self._buffer, size)
        if not pair:
            raise ValueError('invalid projection')
        self._pending = group
        return pair & 63, pair >> 6

    finish = m.Stream.finish
