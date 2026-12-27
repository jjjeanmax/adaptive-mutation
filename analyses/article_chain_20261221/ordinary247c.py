"""Штатное повторение работы при временно закрытой книге. Только в памяти."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from queue import SimpleQueue
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
DEST = HERE / 'ordinary247c.json'
PLAN = HERE / 'PLAN247C.md'
FAMILIES = ('stable','pair','rolling')
OPEN, READ = 3, 2


def check(ok):
    if not ok:
        raise ValueError('Нарушена независимая сверка книги 247В')


def pack(o):
    return (json.dumps(o,sort_keys=True,separators=(',',':'))+'\n').encode()


def digest(raw):
    return sha256(raw).hexdigest()


class Request(NamedTuple):
    number: int
    cycle: int
    sections: tuple


class Message(NamedTuple):
    request: Request
    position: int  # −1 для регистрации


class Result(NamedTuple):
    message: Message
    period: int
    status: int
    section: int
    values: tuple


def design():
    return product(FAMILIES,range(5),range(1,6),(1,2))


def permitted(number,family,length,cycles):
    count=1+FAMILIES.index(family)
    return tuple(Request(number,c,tuple((number + j%count)%3 for j in range(length)))
                 for c in range(1,cycles+1))


def issue_book(order):
    book={}
    for section in range(3):
        value=1000*order.number+100*order.cycle+20*section
        entries=[]
        for _ in range(8):
            entries.append(value)
            value+=2
        book[section]=tuple(entries)
    return book


def execute(orders,failures):
    """Источник периода и обработчик используют запись готовности и саму книгу."""
    fifo=SimpleQueue()
    registered=[]
    receipts=[]
    delivered=[]
    for req in orders:
        fifo.put(Message(req,-1))
        period=0
        book=None
        while not fifo.empty():
            item=fifo.get_nowait()
            if item.position<0:
                # Сначала закрывается период и регистрируется выпуск книги.
                released=period>=failures
                registered.append((req.number,req.cycle,period,released))
                if released:
                    book=issue_book(req)
                # Код результата определяется наличием реальных чисел.
                if book is None:
                    receipts.append(Result(item,period,409,-1,()))
                    period+=1
                    fifo.put(item)
                else:
                    receipts.append(Result(item,period,200,-1,()))
                    for index in range(len(item.request.sections)):
                        fifo.put(Message(item.request,index))
            else:
                section=item.request.sections[item.position]
                values=book[section]
                receipts.append(Result(item,period,200,section,values))
                delivered.append((req.cycle,item.position,section,len(values),sum(values)))
    return registered,receipts,delivered


def verify(orders,failures,registered,receipts,delivered):
    """Расчёт только из поручения, вне кода выпуска и чтения книги."""
    expected=[]
    r=0
    j=0
    for cycle,req in enumerate(orders,1):
        check(req.cycle==cycle and req.number==orders[0].number)
        for period in range(failures+1):
            check(r<len(registered) and j<len(receipts))
            ready=period==failures
            check(registered[r]==(req.number,cycle,period,ready))
            check(receipts[j]==Result(Message(req,-1),period,200 if ready else 409,-1,()))
            r+=1
            j+=1
        for pos,section in enumerate(req.sections):
            check(j<len(receipts) and 0<=section<3)
            row=receipts[j]
            initial=20*(5*(10*req.number+cycle)+section)
            numbers=tuple(initial+2*i for i in range(8))
            check(row==Result(Message(req,pos),failures,200,section,numbers))
            total=4*(initial+initial+14)
            expected.append((cycle,pos,section,8,total))
            j+=1
    check((r,j)==(len(registered),len(receipts)))
    check(expected==delivered)
    return sum(t[-1] for t in expected)


def events(family,failures,cycles,registered,receipts):
    out=[]
    ready=[]
    signals=iter(registered)
    for result in receipts:
        registration=result.message.position==-1
        out.append(['POST' if registration else 'GET',0,OPEN if registration else READ,
                    result.status,not registration])
        ready.append(next(signals)[-1] if registration else None)
    check(next(signals,None) is None)
    return dict(family=family,failures=failures,cycles=cycles,events=out,readiness=ready)


def generate():
    hashes={name:sha256() for name in ('orders','periods','outcomes','final')}
    runs=[]
    totals=Counter()
    for no,(family,failures,length,cycles) in enumerate(design(),1):
        orders=permitted(no,family,length,cycles)
        hashes['orders'].update(pack(orders))
        reg,receipts,delivered=execute(orders,failures)
        total=verify(orders,failures,reg,receipts,delivered)
        hashes['periods'].update(pack(reg))
        hashes['outcomes'].update(pack(receipts))
        hashes['final'].update(pack((no,delivered,total)))
        runs.append(events(family,failures,cycles,reg,receipts))
        totals.update(runs=1,events=len(receipts),opens=len(orders),reads=len(delivered),
                      closed=sum(not x[-1] for x in reg),numbers=len(delivered)*8,
                      repeated=sum(t[0]>1 for t in delivered),sum=total)
    return dict(runs=runs,totals=totals,proof={k:v.hexdigest() for k,v in hashes.items()},
                plan=digest(PLAN.read_bytes()),program=digest(Path(__file__).read_bytes()),
                corporate=None,delivery=None)


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw=pack(generate())
    if sys.argv[1:]:
        with DEST.open('xb') as f:
            f.write(raw)
    check(raw==DEST.read_bytes().replace(b'\r\n',b'\n'))
    print('Байт',len(raw),'SHA-256',digest(raw))
    print(json.loads(raw)['totals'])
