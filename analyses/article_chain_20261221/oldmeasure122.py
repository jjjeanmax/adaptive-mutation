"""One-pass passive replay on 72 earlier records. Labels never enter the worker."""
from hashlib import sha256
from pathlib import Path
import random
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure122 as r
from measure122 import HERE, require, pack, encode, decode, m, z, sha, STEP
import live119
import measure119 as old
import phase_archive82 as earlier
from phase_refresh import Refresh, Joint, Snapshot, DELAY

RULES=('renew','ten','mix','veto','fresh','refresh')
TICKS=range(4,361)
STOP=360*STEP
FILES=(*old.FILES,*m.FILES,*r.FILES,'oldmeasure122.py','PRIOR122.md','phase_archive82.py')


def pins():
    return {f:sha(HERE/f) for f in FILES}


class Worker:
    def __init__(self):
        self.base=live119.Combined()
        self.snapshot=Snapshot(DELAY)
        self.model=Joint(m.load())
        self.refresh=Refresh()

    def update(self,request):
        row,frame=request
        tick,final=row['tick'],row['final']
        ids=row['session'],row['task']
        require(final==(tick==360) and tick in TICKS,'horizon')
        base=self.base.update(row)
        top,prob=base['top'],base['prob']
        status=base['source']
        renew=base['responses']['renew'][0][1]
        ten=self.snapshot.apply(ids,tick,frame,renew,status,final)
        joint,_=self.model.step(ids,tick,row['events'],frame,final,ten,status)
        mix,veto=joint['mix'],joint['veto']
        selected=self.refresh.step(ids,tick,row['events'],frame,renew,ten,status=='observed',
                                   top,prob,mix,veto,final)
        return [*ids,tick,renew,ten,mix,veto,selected['fresh'],selected['refresh']]

    def closed(self):
        require(not self.snapshot.entries and not self.model.features.state and
                not self.refresh.state and not self.base.agree.active and not self.base.recheck.entries
                and all(v==-1 for v in self.base.last.values())
                and all(not t.entries for t in self.base.rules.values()),'leaked state')


def serve():
    with earlier.threadpool_limits(limits=1):
        engine=Worker()
        out=sys.stdout.buffer
        out.write(pack('ready'))
        out.flush()
        for line in sys.stdin.buffer:
            require(line.endswith(b'\n'),'line')
            out.write(pack(engine.update(z.parse(line))))
            out.flush()
        engine.closed()


def streams(records,mode):
    i=m.MODES.index(mode)
    drop,delay,aux=(random.Random(n) for n in (1227100+i,1227200+i,1227300))
    for j,record in enumerate(records):
        batches,_=m.server(record['events'],mode,drop,delay)
        slots=z.lanes(record)
        messages=[]
        for tick,events in zip(TICKS,batches[:len(TICKS)],strict=True):
            frame=m.f.snapshot(slots,tick*STEP,[aux.random()<.1 for _ in range(2)])
            row=dict(session=f's{j:011d}',task=f't{j:011d}',tick=tick,final=tick==360,
                     sources=old.SOURCES,events=events)
            messages.append([row,frame])
        yield messages


def check(reply,row):
    require(type(reply) is list and len(reply)==3+len(RULES)
            and reply[:3]==[row['session'],row['task'],row['tick']]
            and all(type(v) is int and v in range(7) for v in reply[3:]),'scope or codes')


def measure(root,mode,write):
    path=HERE/(mode+'122_earlier.json')
    require(mode in m.MODES and not(write and path.exists()),'mode or destination')
    files=pins()
    records=earlier.read(root)
    previous=None if write else z.read(path.stem)
    require(write or previous['files']==files and previous['mode']==mode and
            len(previous['runs'])==len(records) and previous['archive']==earlier.PIN,'inputs')
    runs=[]
    cmd=[sys.executable,'-I','-B',str(HERE/'oldmeasure122.py'),'--worker']
    with subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE) as p:
        try:
            require(z.parse(p.stdout.readline())=='ready','worker')
            for i,messages in enumerate(streams(records,mode)):
                digest=sha256()
                codes=[]
                clock=[]
                for message in messages:
                    start=time.perf_counter_ns()
                    wire=pack(message)
                    p.stdin.write(wire)
                    p.stdin.flush()
                    response=p.stdout.readline()
                    reply=z.parse(response)
                    check(reply,message[0])
                    clock.append(time.perf_counter_ns()-start)
                    digest.update(wire)
                    digest.update(response)
                    codes.append(reply[3:])
                saved=[digest.hexdigest(),encode(codes),encode(clock)]
                require(write or saved[:2]==previous['runs'][i][:2],'different response')
                runs.append(saved)
                if len(runs)%24==0:
                    print(mode,len(runs),flush=True)
        finally:
            p.stdin.close()
        require(p.wait(timeout=20)==0 and len(runs)==72,'worker exit')
    if write:
        with path.open('xb') as f:
            f.write(pack(dict(archive=earlier.PIN,files=files,mode=mode,names=list(RULES),runs=runs)))
    print(sha(path))


if __name__=='__main__':
    if sys.argv[1:]==['--worker']:
        serve()
    else:
        folder,mode,*flags=sys.argv[1:]
        require(flags in ([],['--write']),'flags')
        measure(Path(folder),mode,bool(flags))
