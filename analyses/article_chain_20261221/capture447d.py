"""Paired physical measurements. Only memory pages are read at workers."""
from hashlib import sha256
from itertools import zip_longest
import json
from pathlib import Path
from queue import SimpleQueue
from random import Random
import sys
from threading import Thread
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture447 import c, labelled, Training, rows, Counts, training, require, commit, seal_digest
from phase_dispatch447 import QueueEstimate, Ticket, Rule, ARMS

MODES = ("joint","split","single")
PAGE = bytes(range(256))*256
EXPECTED = zlib.crc32(PAGE)


def inputs():
    for path,pin in c.a.PINS.items():
        name = Path(path).stem
        if name == "r06":
            continue
        data = c.safe(c.a.BASE/path).read_bytes()
        require(sha256(data).hexdigest() == pin)
        for rec in json.loads(zlib.decompress(data)):
            if rec["split"] == "validation":
                yield name,rec["id"], [[r for r in rec["rows"] if r[5] == role]
                                     for role in c.ref.ACTORS]


def program(lines, seed, flip, mode):
    rng = Random(seed)
    plan = []
    for group in zip_longest(*lines):
        order = [j for j in (0,1) if group[j] is not None]
        rng.shuffle(order)
        actions = tuple((j^flip,group[j]) for j in order)
        if mode == "single":
            plan.extend((a,) for a in actions)
        else:
            plan.append(actions)
    return plan


class Pool:
    def __init__(self):
        self.queues = [SimpleQueue() for _ in range(2)]
        self.done = SimpleQueue()
        self.threads = [Thread(target=self.receiver,args=(q,)) for q in self.queues]
        for t in self.threads:
            t.start()

    def receiver(self, q):
        for message in iter(q.get, None):
            start = now()
            owner, token, op, ticket = message
            try:
                reply = ticket.consume(owner,token,op) if ticket is not None else None
                record = (owner,token,op,reply)
                used = now()
                read = now()
                digest = zlib.crc32(PAGE)
                end = now()
                self.done.put((*record,start,used,read,end,digest))
            except Exception as exc:
                self.done.put(exc)

    def close(self):
        for q in self.queues:
            q.put(None)
        for t in self.threads:
            t.join()

    def execute(self, steps, mode, rule):
        model = QueueEstimate(rule) if rule else None
        owners = object(), object()
        results = []
        for step in steps:
            tasks = {j:object() for j,_ in step}
            intake,offered,sent,replies = {},{},{},{}
            begin = now()
            def accept(j, op):
                intake[j] = now()
                if model:
                    model.accept(j, op)
            if mode == "joint":
                for j,(op,_) in step:
                    accept(j,op)
            for j,(op,_) in step:
                if mode != "joint":
                    accept(j,op)
                token = tasks[j]
                ticket = Ticket(owners[j],token,op,model.issue(j)) if model else None
                offered[j] = now()
                message = (owners[j],token,op,ticket)
                sent[j] = now()
                self.queues[j].put(message)
            for _ in step:
                result = self.done.get(timeout=10)
                if isinstance(result,Exception):
                    raise result
                owner,token,kind,reply,start,used,read,end,digest = result
                j = owners.index(owner)
                require(token is tasks[j] and j not in replies and digest == EXPECTED)
                require((reply is not None) == bool(model))
                stamps = (intake[j],offered[j],sent[j],start,used,read,end)
                require(tuple(sorted(stamps)) == stamps)
                replies[j] = kind, reply, tuple(t-begin for t in stamps)
            for j,(op,_) in step:
                require(replies[j][0] == op)
            results.append(tuple(replies[j] for j,_ in step))
            if model:
                model.finish({j:code for j,(_,code) in step})
        return results


def capture(smoke):
    params,info = training()
    rule = Rule(params[1],Training(labelled()),Counts(rows()))
    pool = Pool()
    rng = Random(447091 if smoke else 447092)
    pins,blocks = [],[]
    n = 0
    try:
        for name,key,raw in inputs():
            lines = [[(c.a.operation(r),r[4]) for r in line] for line in raw]
            n += sum(map(len,lines))
            seed, flip = rng.randrange(2**32), rng.randrange(2)
            cells = list(MODES)
            rng.shuffle(cells)
            data = {}
            for mode in cells:
                steps = program(lines,seed,flip,mode)
                order = [0,1]
                rng.shuffle(order)
                pair = [None,None]
                for active in order:
                    pair[active] = pool.execute(steps,mode,rule if active else None)
                data[mode] = pair
            bundle = (name,key,seed,flip,data)
            pins.append(seal_digest(bundle))
            blocks.append(zlib.compress(json.dumps(bundle,separators=(",",":")).encode(),1))
            if smoke and len(blocks) == 4:
                break
    finally:
        pool.close()
    require(smoke or (n == 29190 and len(pins) == 48))
    return blocks,pins,dict(info,modes=list(MODES),methods=list(ARMS),operations=n,version=sys.version.split()[0])


if __name__ == "__main__":
    require(sys.argv[1:] in (["--smoke"],["--collect"]))
    smoke = sys.argv[1] == "--smoke"
    path = HERE/"results447d.json"
    require(smoke or not path.exists())
    blocks,pins,info = capture(smoke)
    seal = None if smoke else commit(pins,info,"seal447d2.json")
    from score447d import score
    doc = dict(seal=seal,**score(blocks,pins,smoke))
    if not smoke:
        with path.open("x", encoding="utf8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True, indent=1)
            f.write("\n")
    for mode in MODES:
        print(mode, doc["metrics"][mode]["all"]["bound"])
