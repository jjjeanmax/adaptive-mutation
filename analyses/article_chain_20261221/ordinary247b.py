"""Воспроизводимые штатные задания над локальными численными показаниями."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
DEST = HERE / 'ordinary247b.json'
PLAN = HERE / 'PLAN247B.md'
FAMILIES = ('catalog', 'description', 'copy', 'mixed', 'alternate')
CYCLES = (1, 2, 4, 8)
LENGTHS = (1, 3, 5, 9)
DESCRIBE, CATALOG, OPEN, COPY, READ_COPY = range(1, 6)
READS = (DESCRIBE, CATALOG, READ_COPY)


def require(ok):
    if not ok:
        raise ValueError('Нарушена сверка 247Б')


def pack(o):
    return (json.dumps(o, ensure_ascii=False, sort_keys=True, separators=(',', ':'))+'\n').encode()


def digest(blob):
    return sha256(blob).hexdigest()


class Assignment(NamedTuple):
    attempt: int
    step: int
    version: int
    service: int
    operation: int
    channel: int


class Receipt(NamedTuple):
    key: Assignment
    ticket: int
    status: int
    values: tuple


class Delivered(NamedTuple):
    step: int
    version: int
    values: tuple


def design():
    return product(FAMILIES,CYCLES,LENGTHS,range(4))


def authorize(attempt, family, cycles, length, variant):
    """Поручение фиксируется полностью до создания численных объектов."""
    require(family in FAMILIES and cycles in CYCLES and length in LENGTHS
            and variant in range(4))
    tasks=[]
    def add(service, op, channel=-1):
        tasks.append(Assignment(attempt,len(tasks),version,service,op,channel))
    for version in range(1,cycles+1):
        site=variant%2
        if family=='alternate':
            site=(site+version-1)%2
        add(site,OPEN)
        if family=='mixed':
            add(site,DESCRIBE)
        for i in range(length):
            ch=(attempt + (i+version if variant>=2 else 0))%4
            if family in ('description','alternate'):
                add(site,DESCRIBE)
            if family in ('catalog','description','alternate') or (family=='mixed' and i%2==0):
                add(site,CATALOG,ch)
            if family in ('copy','alternate') or (family=='mixed' and i%2):
                add(site,COPY,ch)
                add(1-site,READ_COPY,ch)
    return tuple(tasks)


def storage(attempt):
    """Два независимых локальных хранилища четырёх последовательностей."""
    sites=[]
    for site in range(2):
        channels={}
        for channel in range(4):
            value=1000*attempt+100*site+20*channel
            observations=[]
            for _ in range(12):
                observations.append(value)
                value+=1
            channels[channel]=tuple(observations)
        sites.append(channels)
    return sites


class Service:
    def __init__(self,attempt):
        self.attempt=attempt
        self.sites=storage(attempt)
        self.archive={}
        self.version=0
        self.site=None
        self.ticket=None
        self.step=0

    def execute(self,job):
        require((job.attempt,job.step)==(self.attempt,self.step))
        if job.operation==OPEN:
            require(job.version==self.version+1)
            self.site=job.service
            self.version=job.version
            self.ticket=100*self.attempt+self.version
            values=(self.ticket,)
        else:
            require(job.version==self.version and self.ticket is not None)
            require(job.service==(1-self.site if job.operation==READ_COPY else self.site))
            local=self.sites[self.site]
            if job.operation==DESCRIBE:
                values=(len(local),sum(len(x) for x in local.values()))
            elif job.operation==CATALOG:
                values=local[job.channel]
            elif job.operation==COPY:
                snapshot=tuple(v for v in local[job.channel])
                self.archive[self.version,1-self.site,job.channel]=snapshot
                values=(len(snapshot),sum(snapshot))
            else:
                require(job.operation==READ_COPY)
                values=self.archive[self.version,job.service,job.channel]
        self.step+=1
        return Receipt(Assignment(self.attempt,self.step-1,self.version,
                                   job.service,job.operation,job.channel),
                       self.ticket,200,values)


class Receiver:
    def __init__(self):
        self.rows=[]
        self.count=0
        self.total=0

    def accept(self,receipt):
        if receipt.key.operation in READS:
            values=tuple(v for v in receipt.values)
            self.rows.append(Delivered(receipt.key.step,receipt.key.version,values))
            self.count+=len(values)
            self.total+=sum(values)


def perform(order):
    service=Service(order[0].attempt)
    receiver=Receiver()
    history=[]
    for part in order:
        receipt=service.execute(part)
        history.append(receipt)
        receiver.accept(receipt)
    return history,receiver,service.archive


def verify(order,history,receiver,archive):
    """Закрытая арифметическая сверка по распоряжению, без чтения хранилища."""
    expected=[]
    snapshots={}
    attempt=order[0].attempt
    version=0
    count=total=0
    for index,(job,receipt) in enumerate(zip(order,history,strict=True)):
        require(job.attempt==attempt and job.step==index and receipt.key==job)
        require(receipt.status==200 and receipt.ticket==100*attempt+job.version)
        if job.operation==OPEN:
            version+=1
            site=job.service
            values=(100*attempt+version,)
        elif job.operation==DESCRIBE:
            require(job.service==site)
            values=(4,48)
        else:
            require(job.channel in range(4))
            require(job.service==(1-site if job.operation==READ_COPY else site))
            # Закрытая формула проверяет каждое показание по его координатам.
            values=tuple(((attempt*10+site)*5+job.channel)*20+i for i in range(12))
            if job.operation==COPY:
                snapshots[version,1-site,job.channel]=values
                values=(12,12*values[0]+66)
            elif job.operation==READ_COPY:
                require((version,job.service,job.channel) in snapshots)
            else:
                require(job.operation==CATALOG)
        require(version==job.version and tuple(receipt.values)==values)
        if job.operation in READS:
            count+=len(values)
            total+=sum(values)
            expected.append(Delivered(index,version,values))
    require(expected==receiver.rows and total==receiver.total and count==receiver.count)
    require(snapshots==archive)
    return count,total


def events(history):
    return [['GET' if r.key.operation in READS else 'POST',
             r.key.service,r.key.operation,r.status,r.key.operation in READS]
            for r in history]


def generate():
    hashes=[sha256() for _ in range(3)]
    result=[]
    stats={}
    for attempt,spec in enumerate(design(),1):
        family=spec[0]
        order=authorize(attempt,*spec)
        hashes[0].update(pack(order))
        history,receiver,archive=perform(order)
        hashes[1].update(pack(history))
        count,total=verify(order,history,receiver,archive)
        hashes[2].update(pack((attempt,receiver.rows,count,total,sorted(archive.items()))))
        result.append(dict(family=family,events=events(history)))
        c=stats.setdefault(family,Counter())
        c.update(runs=1,events=len(history),values=count,reads=len(receiver.rows),
                 opens=spec[1],copies=sum(j.operation==COPY for j in order),
                 after_reopen=sum(j.version>1 and j.operation in READS for j in order),
                 checks=total)
        c['longest']=max(c['longest'],len(history))
    proof=dict(zip(('order','executed','delivered'),(h.hexdigest() for h in hashes),strict=True))
    return dict(runs=result,totals=stats,proof=proof,plan=digest(PLAN.read_bytes()),
                program=digest(Path(__file__).read_bytes()),delivery=None,corporate=None)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    raw=pack(generate())
    require(len(raw)<350000)
    if sys.argv[1:]:
        with DEST.open('xb') as f:
            f.write(raw)
    require(raw==DEST.read_bytes().replace(b'\r\n',b'\n'))
    print('Байт',len(raw),'SHA-256',digest(raw))
