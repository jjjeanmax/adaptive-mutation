"""Anonymous numeric tasks only. All workers and channels are local."""
import ctypes as C
from ctypes import wintypes as W
import json
import mmap
from multiprocessing.connection import Listener, Client
import struct
import sys
from time import perf_counter_ns as now


def need(ok):
    if not ok:
        raise ValueError('bad numerical trial')


def client_id(channel):
    pid = W.DWORD()
    api = C.WinDLL('kernel32', use_last_error=True).GetNamedPipeClientProcessId
    api.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
    api.restype = W.BOOL
    if not api(channel.fileno(), C.byref(pid)):
        raise C.WinError(C.get_last_error())
    return pid.value


def send(ch, value):
    ch.send_bytes(json.dumps(value,separators=(',',':')).encode('ascii'))


def recv(ch):
    need(ch.poll(30))
    return json.loads(ch.recv_bytes(4096))


def local(addr):
    need(addr.startswith('\\\\.\\pipe\\') and len(addr)<240)
    return addr


def channel(addr):
    return Client(local(addr), family='AF_PIPE')


def listen(addr):
    return Listener(local(addr), family='AF_PIPE')


SIZE = 64*4096
PART = struct.Struct('<IIIQQ')


def region(key):
    need(key.startswith('Local\\study292u-'))
    return mmap.mmap(-1,SIZE,tagname=key)


def run(addr,name):
    with channel(addr) as upstream, region(name) as slot:
        send(upstream,1)
        while True:
            work = recv(upstream)
            if work==0:
                return
            index,task,part,n = work
            need(0<index<4096 and 0<=task<512 and part in (1,2) and n in (256,65536))
            at = now()
            chunk = sum(x*x for x in range(1,9)) + (part-1)
            used = now()
            offset = 64*index
            PART.pack_into(slot,offset,index,task,part,chunk,used)
            # One writer, one fresh slot, one aligned byte published last.
            slot[offset+32] = 1
            total = chunk + sum(x*x for x in range(9,n+1))
            end = now()
            struct.pack_into('<QQQ',slot,offset+40,at,end,total)
            send(upstream,[index,task,part,n,at,used,end,total])


def relay(addr,one,two):
    with listen(one) as left, listen(two) as right, channel(addr) as upstream:
        send(upstream,1)
        workers = [left.accept(),right.accept()]
        try:
            need(all(recv(w)==1 for w in workers))
            send(upstream,[client_id(w) for w in workers])
            while True:
                batch=recv(upstream)
                if batch==0:
                    for w in workers:
                        send(w,0)
                    return
                need(sorted(k for k,_ in batch)==[0,1])
                for k,msg in batch:
                    send(workers[k],msg)
                send(upstream,[[k,recv(w)] for k,w in enumerate(workers)])
        finally:
            for w in workers:
                w.close()


if __name__=='__main__':
    if sys.argv[1]=='worker':
        run(*sys.argv[2:])
    elif sys.argv[1]=='relay':
        relay(*sys.argv[2:])
