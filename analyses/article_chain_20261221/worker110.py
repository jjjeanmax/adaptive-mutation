"""Only a fixed local memory read. One long-lived endpoint per lane."""
import io
import json
import sys
import time

now = time.perf_counter_ns


def send(data):
    sys.stdout.buffer.write((json.dumps(data,separators=(',',':'))+'\n').encode('ascii'))
    sys.stdout.buffer.flush()


def work(task,wait):
    src = sys.stdin.buffer
    block = io.BytesIO(bytes(range(128)))
    epoch = -1
    send([task,wait])
    for raw in src:
        n, tick, keys = json.loads(raw)
        if n!=epoch:
            if n!=epoch+1 or tick!=4:
                raise ValueError('epoch')
            epoch = n
            serial = 0
            next_tick = 4
        if tick!=next_tick:
            raise ValueError('sequence')
        next_tick+=1
        pending=[]
        session=f's{epoch:011d}'
        for key in keys:
            serial+=1
            pending.append([session,task,1,key,serial,now()])
        send([tick,pending])
        if wait and json.loads(src.readline())!=[n,tick,len(keys)]:
            raise ValueError('receipt')
        answers=[]
        for row in pending:
            start=now()
            block.seek(0)
            count=len(block.read())
            end=now()
            answers.append([row,start,end,count])
        send([tick,answers])


if __name__=='__main__':
    work(sys.argv[1],bool(int(sys.argv[2])))
