"""One private in-memory SQLite service. No extension loading or arbitrary SQL input."""
import ctypes as C
from pathlib import Path
import _sqlite3
import sys
from ctypes.util import find_library


def library():
    if sys.platform == 'win32':
        path = Path(_sqlite3.__file__).with_name('sqlite3.dll')
    else:
        path = find_library('sqlite3')
        if not path:
            raise OSError('system SQLite library not found')
    return C.CDLL(str(path))


lib = library()
P, S, I = C.c_void_p, C.c_char_p, C.c_int
OUT = C.POINTER(P)
ROW, DONE = 100, 101


def api(name, ret, *args):
    f = getattr(lib, 'sqlite3_' + name)
    f.restype, f.argtypes = ret, args
    return f


version = api('libversion', S)
connect = api('open', I, S, OUT)
close = api('close', I, P)
sql = api('exec', I, P, S, P, P, P)
prepare = api('prepare_v2', I, P, S, I, OUT, P)
readonly = api('stmt_readonly', I, P)
columns = api('column_count', I, P)
reset = api('reset', I, P)
clear = api('clear_bindings', I, P)
destroy = api('finalize', I, P)
bind = api('bind_blob', I, P, I, S, I, P)
number = api('bind_int', I, P, I, I)
step = api('step', I, P)
blob = api('column_blob', P, P, I)
length = api('column_bytes', I, P, I)
integer = api('column_int', I, P, I)
TRANSIENT = P(-1)


def check(rc, want=0):
    if rc != want:
        raise RuntimeError(f'SQLite {rc} expected {want}')


class Statement:
    def __init__(self, db, command):
        self.ptr = P()
        check(prepare(db,command,-1,C.byref(self.ptr),None))

    def shape(self):
        if not self.ptr:
            raise ValueError('retired')
        return bool(readonly(self.ptr)), columns(self.ptr)

    def bind(self, value, enabled):
        check(bind(self.ptr,1,value,len(value),TRANSIENT))
        check(number(self.ptr,2,enabled))

    def finish(self):
        check(reset(self.ptr))
        check(clear(self.ptr))

    def retire(self):
        if self.ptr:
            rc = destroy(self.ptr)
            self.ptr = None
            check(rc)


class Store:
    def __init__(self):
        self.db = P()
        check(connect(b':memory:', C.byref(self.db)))
        check(sql(self.db, b"""
        pragma temp_store=memory;
        create table source(id integer primary key,payload blob);
        insert into source values(0,zeroblob(64)), (1,zeroblob(65536));
        create table idx(payload blob primary key, hit integer);
        insert into idx select payload, 17 from source;
        create table sink(payload blob);
        create table audit(n integer);
        create trigger stored after insert on sink
        begin insert into audit values(length(new.payload)); end;
        """,None,None,None))
        self.read = Statement(self.db,b'select payload from source where id=?1')
        self.effect = Statement(self.db,b'select n from audit')
        self.hot = self.pair()

    def pair(self):
        return (Statement(self.db,b'select hit from idx where payload=?1 and ?2'),
                Statement(self.db,b'insert into sink(payload) select ?1 where ?2'))

    def fetch(self, size):
        p = self.read.ptr
        check(number(p,1,size))
        check(step(p),ROW)
        data = C.string_at(blob(p,0),length(p,0))
        check(step(p),DONE)
        self.read.finish()
        return data

    def execute(self, cmd):
        p = cmd.ptr
        rc = step(p)
        if rc == ROW:
            if integer(p,0) != 17:
                raise RuntimeError('invalid match')
            check(step(p),DONE)
        else:
            check(rc,DONE)
        cmd.finish()
        q = self.effect.ptr
        audit = step(q)
        n = 0
        if audit == ROW:
            n = integer(q,0)
            check(step(q),DONE)
        else:
            check(audit,DONE)
        self.effect.finish()
        check(sql(self.db,b'delete from sink; delete from audit;',None,None,None))
        return rc == ROW, n

    def close(self):
        for obj in (*self.hot,self.read,self.effect):
            obj.retire()
        check(close(self.db))
