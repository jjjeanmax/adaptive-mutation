"""Bounded test stimulus: ordinary file work and an intentionally interrupted observation channel."""
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import threading
import time
import uuid

from scheduler import Station

NS = time.monotonic_ns
MS = 1_000_000
SOURCE_PERIOD = 4*MS
STREAM_DURATION = 6_000*MS


def wait(at):
    remaining = at-NS()
    if remaining>0:
        time.sleep(remaining/1e9)


class ObservationLink:
    def __init__(self, station, sid):
        self.observer,self.peer=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
        self.observer.settimeout(.150)
        self.station=station
        self.sid=sid
        self.thread=threading.Thread(target=self._serve)
        self.thread.start()

    def _serve(self):
        while True:
            request=self.peer.recv(64)
            if request == b"stop":
                return
            result=self.station.census(self.sid)
            self.peer.send(json.dumps([request.decode(),result],separators=(",",":")).encode())

    def snapshot(self, slot):
        token=str(slot)
        self.observer.send(token.encode())
        got,counts=json.loads(self.observer.recv(512))
        if got!=token:
            raise ValueError("state response ID changed")
        return counts

    def cut(self):
        self.observer.send(b"stop")
        self.thread.join(timeout=1)
        if self.thread.is_alive():
            raise RuntimeError("observation endpoint did not stop")
        self.peer.close()
        # Observer socket remains alive; its next send to the disconnected peer must really fail.

    def close(self):
        self.observer.close()


def drive(root, sid, origin, emit):
    """Keep collecting source evidence locally while interrupted telemetry is withheld from the stream."""
    directory=root/"directory"
    directory.mkdir()
    for i in range(8):
        (directory/str(i)).write_text(str(i))
    file=root/"blocks"
    file.write_bytes(bytes(range(128))*16)
    worker=Station({"A":directory,"B":file})
    peer=uuid.uuid4().hex
    counts={"registered":0,"foreign":0}
    physical=[]
    failures=[]
    skipped=0
    link=ObservationLink(worker,sid)

    def workload():
        items=[]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            for idx in range(24):
                start=origin+(80+idx*230)*MS
                wait(start)
                for actual_sid,code,period in ((sid,"AB"[idx%2],96),(peer,"AB"[(idx+1)%2],62)):
                    items.append((actual_sid,pool.submit(worker.submit,actual_sid,code,
                                                      [start,start+period*MS,start+2*period*MS])))
            for actor,f in items:
                if f.result()!=3:
                    raise ValueError("incomplete three-page work")
                counts["registered" if actor==sid else "foreign"]+=1

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        work=pool.submit(workload)
        slot=0
        disconnected=False
        recovered=False
        try:
            while slot*SOURCE_PERIOD<STREAM_DURATION:
                wait(origin+slot*SOURCE_PERIOD)
                now=NS()
                actual=max(slot,(now-origin)//SOURCE_PERIOD)
                if actual*SOURCE_PERIOD>=STREAM_DURATION:
                    break
                skipped+=actual-slot
                elapsed=now-origin
                if not disconnected and elapsed>=2000*MS:
                    link.cut()
                    disconnected=True
                    try:
                        link.snapshot(actual)
                    except OSError as exc:
                        failures.append({"ns":NS(),"type":type(exc).__name__,"errno":exc.errno})
                        # The observed error is exactly one received failed poll.
                        row=dict(slot=actual,lower_ns=now,received_ns=NS(),ok=False,
                                 a=None,b=None,a_depth=None,b_depth=None)
                        emit(row)
                        physical.append(row)
                    else:
                        raise RuntimeError("peer closed without reported transport failure")
                    link.close()
                elif disconnected and not recovered and elapsed>=3600*MS:
                    link=ObservationLink(worker,sid)
                    recovered=True
                if (not disconnected or recovered) and elapsed>=400*MS:
                    snap=link.snapshot(actual)
                    row=dict(slot=actual,lower_ns=now,received_ns=NS(),ok=True,**snap)
                    emit(row)
                    physical.append(row)
                slot=actual+1
            work.result()
        finally:
            if not disconnected or recovered:
                link.cut()
                link.close()
            worker.close()
    if not recovered or len(failures)!=1 or counts!={"registered":24,"foreign":24}:
        raise ValueError("incomplete qualification")
    return {"observed_failure":failures,"read_calls":counts,"samples":physical,"skipped_poll_slots":skipped}
