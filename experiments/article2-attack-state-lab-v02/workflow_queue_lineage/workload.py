"""Ordinary per-session directory/file requests. All numbers are millisecond offsets."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
from time import monotonic_ns,sleep

GROUPS=12
PERIOD=15_000_000
MS=1_000_000
HORIZON=150*PERIOD
MODES=("q2","q3")
CODES=("A","B")


def phase(ns):
    return "ordinary" if ns<=1530*MS else "silence" if ns<=1755*MS else "restored"


def active(group,actor,code):
    return code in (("A",),("B",),CODES,())[(group+actor)%4]


def schedule(group,actor):
    result=[]
    for ci,code in enumerate(CODES):
        j=(group*7+actor*9+ci*5)%15+ci*15
        # 2+1 and a true four-page job that naturally passes through a three-page state.
        # All three types of negative evidence occur in a wholly negative session.
        for offset,delays in ((60,(22,87)),(84,(72,)),(266,(18,52,81,120)),
                              (490,(22,67)),(507,(86,)),(800,(17,55,80,141)),
                              (1050,(36,)),(1335,(12,41,68,122)),
                              (1570,(25,55,95,142)),(1850,(17,69)),(1880,(58,))):
            result.append((offset+j,code,delays))
        if active(group,actor,code):
            # A real three-page job overlapping 2+1 and another crossing recovery.
            for offset,delays in ((65,(12,37,77)),(455,(15,70,146)),(794,(25,75,108)),
                                  (1130,(20,41,77)),(1590,(14,90,221)), (1860,(20,62,92)), (2050,(11,42,82))):
                result.append((offset+j,code,delays))
    return sorted(result)


def wait(target):
    delay=target-monotonic_ns()
    if delay>0:
        sleep(delay/1e9)


def caller(connection, endpoint, group, actor):
    connection.send((os.getpid(),int(Path("/proc/self/stat").read_text().rsplit(")",1)[1].split()[19])))
    origin=connection.recv()
    def perform(job):
        offset,code,delays=job
        body=json.dumps([code,delays]).encode()
        with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as peer:
            peer.settimeout(4)
            peer.connect(endpoint)
            lower=monotonic_ns()
            def invoke():
                upper=monotonic_ns()
                peer.sendall(body)
                done=int(peer.recv(40))
                return upper,done,monotonic_ns()
            upper,done,end=invoke()
            end_upper=monotonic_ns()
        if done!=len(delays):
            raise ValueError("incomplete real operation")
        return [actor,code,done,offset,lower-origin,upper-origin,end-origin,end_upper-origin]
    with ThreadPoolExecutor(max_workers=10) as pool:
        jobs=[]
        for job in schedule(group,actor):
            wait(origin+job[0]*MS)
            jobs.append(pool.submit(perform,job))
        connection.send([job.result() for job in jobs])
    connection.close()
