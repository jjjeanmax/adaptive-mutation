"""Own gated Windows workers. No files exchanged. No phase inferred."""
from collections import Counter, defaultdict
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import ctypes as C
from ctypes import wintypes as W
from hashlib import sha256
import json
from pathlib import Path
import subprocess as sp
import sys
from time import perf_counter_ns as now, sleep
from uuid import uuid4

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/"experiments/article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE),str(LAB)]
import job298 as win
from phase_retry450 import Scope, stopped

MS = 10**6
DUE = 250*MS
H = W.HANDLE
fn = win.function
event = fn("CreateEventW",H,H,W.BOOL,W.BOOL,W.LPCWSTR)
release = fn("SetEvent",W.BOOL,H)
port = fn("CreateIoCompletionPort",H,H,H,C.c_size_t,W.DWORD)
attach = fn("SetInformationJobObject",W.BOOL,H,C.c_int,H,W.DWORD)
receive = fn("GetQueuedCompletionStatus",W.BOOL,H,C.POINTER(W.DWORD),
             C.POINTER(C.c_size_t),C.POINTER(H),W.DWORD)
MASKS = ("complete","no_parent","no_zero","neither")
OUT = HERE/"silent452.json"
ok = win.ok


def check(okay):
    if not okay:
        raise ValueError("invalid trial")


def spawn(prefix,role,code,pipe=False):
    return sp.Popen([sys._base_executable,"-I","-B","-S",str(Path(__file__).resolve()),
                     "--worker",prefix,role,str(code)],stdin=sp.DEVNULL,
                    stdout=sp.PIPE if pipe else sys.stdout, creationflags=sp.CREATE_NO_WINDOW)


def worker(prefix,role,code):
    def gate(key):
        e = ok(event(None,True,False,prefix+key))
        try:
            if win.wait(e,15000)!=0:
                raise TimeoutError("own worker deadline")
        finally:
            win.close(e)
    import os
    print(role,os.getpid(),flush=True)
    kids = []
    if role=="root":
        gate("go")
        kids = [spawn(prefix,k,code) for k in ("left","right")]
    if role=="right":
        gate("grow")
        kids = [spawn(prefix,"leaf",code)]
    gate(role)
    check(sum(i*i for i in range(1001))==333833500)
    return code if role=="leaf" else 0


class Port(C.Structure):
    _fields_ = [("key",H),("port",H)]


def packet(handle,delay):
    value,key,pid = W.DWORD(),C.c_size_t(),H()
    if not receive(handle,C.byref(value),C.byref(key),C.byref(pid),delay):
        check(C.get_last_error()==258 and pid.value is None)
        return None
    check(key.value==452)
    return value.value,pid.value


def pin():
    return {f.name:sha256(f.read_bytes()).hexdigest() for f in (
        HERE/"silent452.py",HERE/"job298.py",LAB/"phase_retry450.py",LAB/"phase_task_tree.py")}


def one(index,rows,observed,background):
    prefix = "Local\\Lab02-"+uuid4().hex+"-"
    extra = index%2
    code = (index//2%2)*7
    last = ("left","leaf")[index//4%2]
    first = ("leaf","left")[index//4%2]
    scope = Scope(index,1,index+1,1,1)
    with ExitStack() as stack:
        def own(h):
            stack.callback(win.close,ok(h))
            return h
        gates = {k:own(event(None,True,False,prefix+k))
                 for k in ("go","root","left","right","grow","leaf","added")}
        def allow(key):
            mark = now()
            ok(release(gates[key]))
            return mark
        workers = []
        def cleanup():
            for e in gates.values():
                release(e)
            for p in workers:
                p.wait(timeout=20)
                p.stdout.close()
        channel = own(port(H(-1),None,0,1))
        root = spawn(prefix,"root",code,True)
        workers.append(root)
        stack.callback(cleanup)
        job = win.Group(root,index,index)
        stack.callback(job.close)
        bind = Port(452,channel)
        ok(attach(job.job,7,C.byref(bind),C.sizeof(bind)))
        controls = {}
        def enrolled(p,names):
            expected = set(names)
            for _ in names:
                pair = p.stdout.readline().decode().strip().split()
                check(len(pair)==2 and pair[0] in expected)
                role,pid = pair[0],int(pair[1])
                expected.remove(role)
                if role in ("root","added"):
                    check(pid==p.pid)
                h = own(win.synchronize(0x100000|0x1000,False,pid))
                job.verify(h)
                check(win.wait(h,0)==258)
                controls[role]=h
                observed["enrolled"]+=1
        def ended(role):
            h = controls[role]
            check(win.wait(h,5000)==0)
            bound = now()
            value = W.DWORD()
            ok(win.exitcode(h,C.byref(value)))
            check(value.value==(code if role=="leaf" else 0))
            observed["exits"]+=1
            observed["nonzero"]+=int(value.value!=0)
            return bound
        def reference():
            states = [win.wait(h,0) for h in controls.values()]
            check(all(x in (0,258) for x in states))
            return states.count(258)
        notices = {}
        def listen(kind,start):
            deadline = start+300*MS
            while now()<deadline:
                rec = packet(channel,3)
                mark = now()
                if rec is None:
                    continue
                tag,pid = rec
                if tag==7 and pid==root.pid:
                    notices["parent"] = mark
                if tag==4:
                    check(pid is None)
                    notices["zero"] = mark
                if kind in notices:
                    return
            observed["timeouts"]+=1
        def issue(stage,t0,bound,count):
            before = reference()
            check(before==count)
            for mask in MASKS:
                a = None if "parent" not in notices or mask in ("no_parent","neither") else (scope,1)
                b = None if "zero" not in notices or mask in ("no_zero","neither") else (scope,0)
                for option in ("root","port","reread"):
                    if option=="root":
                        prediction = True if a else None
                    elif option=="port":
                        prediction = stopped(scope,a,b)
                    else:
                        done = int(win.wait(int(root._handle),0)==0)
                        current = job.sample()
                        prediction = stopped(scope,(scope,done),(scope,int(current.active>0)))
                    issued = now()
                    rows.append((stage,mask,option,prediction,before,issued-t0,issued-bound))
            check(before==reference())
        pool = stack.enter_context(ThreadPoolExecutor(max_workers=1))
        def watch(ready):
            # Neither the queue nor the auditor is consulted for a decision.
            limit = now()+3000*MS
            while now()<limit:
                root_end = int(win.wait(int(root._handle),0)==0)
                c = job.sample()
                decision = stopped(scope,(scope,root_end),(scope,int(c.active>0)))
                output = now()
                if decision is True:
                    return output,reference()
                ready.set()
                sleep(.002)
            raise TimeoutError("lost-channel observer")
        def last_exit(role,stage):
            ready = Event()
            task = pool.submit(watch,ready)
            check(ready.wait(1))
            stamp = allow(role)
            listen("zero",stamp)
            finish = ended(role)
            issue(stage,stamp,finish,0)
            output,busy = task.result()
            check(output>=stamp)
            background[stage].append((output-stamp,busy,output-finish))
            return stamp,finish

        enrolled(root,["root"])
        allow("go")
        enrolled(root,["left","right"])
        t = allow("root")
        finish = ended("root")
        listen("parent",t)
        issue("two",t,finish,2)
        allow("grow")
        enrolled(root,["leaf"])
        allow("right")
        ended("right")
        allow(first)
        ended(first)
        issue("one",t,finish,1)
        t,finish = last_exit(last,"empty")
        if extra:
            new = spawn(prefix,"added",code,True)
            workers.append(new)
            ok(win.assign(job.job,int(new._handle)))
            enrolled(new,["added"])
            issue("reopened",t,finish,1)
            notices.pop("zero",None)
            last_exit("added","empty_again")

def summary(n):
    rows,observed = [],Counter(timeouts=0,nonzero=0)
    background = defaultdict(list)
    for i in range(n):
        one(i,rows,observed,background)
    table = defaultdict(Counter)
    samples = defaultdict(list)
    for stage,mask,option,pred,busy,t,delta in rows:
        k = "/".join((stage,mask,option))
        check(t>=delta>=0)
        table[k].update(n=1,correct=int(pred==(busy==0)),unknown=int(pred is None),
                        early=int(pred is True and busy>0),late=int(t>DUE),
                        timely=int(t<=DUE and pred==(busy==0)))
        samples[k].append(t)
    for k,row in table.items():
        a = sorted(samples[k])
        row.update(min_ns=a[0],max_ns=a[-1],median2_ns=a[(len(a)-1)//2]+a[len(a)//2])
    watch = {}
    for stage,values in background.items():
        durations = sorted(t for t,_,_ in values)
        k = len(durations)
        watch[stage] = dict(n=k, min_ns=min(durations),max_ns=max(durations),
                            median2_ns=durations[(k-1)//2]+durations[k//2],
                            active_after=sum(busy>0 for _,busy,_ in values),
                            before_audit=sum(diff<0 for _,_,diff in values),
                            timely=sum(not busy and t<=DUE for t,busy,_ in values))
    return dict(pins=pin(),executions=n,checks=observed,groups=table,watch=watch)


def verify(d,n):
    check(d["pins"]==pin() and d["executions"]==n)
    counts = d["checks"]
    check(counts["enrolled"]==counts["exits"]==n*4+n//2)
    check(counts["nonzero"]==n//2)
    check(len(d["groups"])==60)
    for key,v in d["groups"].items():
        stage,mask,method = key.split("/")
        k = n//2 if stage in ("reopened","empty_again") else n
        check(v["n"]==k and v["correct"]+v["unknown"]+v["early"]==k)
        check(0<=v["correct"]-v["timely"]<=v["late"]<=k)
        check(0<=2*v["min_ns"]<=v["median2_ns"]<=2*v["max_ns"])
        check((v["late"]>0)==(v["max_ns"]>DUE))
        if (method=="port" and mask!="complete") or (
                method=="root" and mask in ("no_parent","neither")):
            check(v["unknown"]==k)
    check(set(d["watch"])=={"empty","empty_again"})
    for stage,v in d["watch"].items():
        check(v["n"]==(n if stage=="empty" else n//2))
        check(v["timely"]+v["active_after"]<=v["n"] and v["before_audit"]<=v["n"])
        check(0<=2*v["min_ns"]<=v["median2_ns"]<=2*v["max_ns"])
    print(counts,d["watch"])
    for k,v in sorted(d["groups"].items()):
        if "complete" in k:
            print(k,v["correct"],v["early"],v["unknown"],v["timely"],round(v["max_ns"]/MS,3))


if __name__=="__main__":
    if sys.argv[1:2]==["--worker"]:
        check(len(sys.argv)==5 and sys.argv[2].startswith("Local\\Lab02-"))
        raise SystemExit(worker(sys.argv[2],sys.argv[3],int(sys.argv[4])))
    check(sys.argv[1:] in (["--verify"],["--collect"],["--smoke"]))
    if sys.argv[1]=="--smoke":
        verify(summary(4),4)
    elif sys.argv[1]=="--collect":
        check(not OUT.exists())
        blob = summary(24)
        verify(blob,24)
        with OUT.open("x",encoding="utf-8",newline="\n") as out:
            json.dump(blob,out,sort_keys=True,indent=1)
            out.write("\n")
    else:
        verify(json.loads(OUT.read_bytes()),24)
