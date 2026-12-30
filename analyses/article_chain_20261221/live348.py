"""Local numerical orders. No traffic, external recipients or publisher access."""
from hashlib import sha256
from pathlib import Path
import json
from random import Random
import sys
from time import perf_counter_ns as now
import zlib

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
import phase_revealed_choice as z

ROOT = Path('G:/dissertation/Lab02/series348')
OBS, USE = ROOT/'commands.z', ROOT/'delivered.z'
METHODS = ('none','last','frequency','overpay','fixed','vary','one_error',
           'half','sender','prefix3','exact')


def check(ok):
    if not ok:
        raise ValueError('inconsistent observation, plan, or use')


def pins():
    check(ROOT.resolve(strict=True).drive.upper()=='G:')
    return {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
            for f in (HERE/'PLAN348.md', HERE/'live348.py', HERE/'score348.py',
                      Path(z.__file__))}


def offer(doc, source, step):
    rng = Random(400000+doc*100+step)
    # Sender generates an initial queue plus one possible replacement.
    rows = [(rng.randint(2,7),0,0)]
    rows.extend((rng.randint(1,14),rng.randint(0,3),rng.randint(0,3))
                for _ in range(5))
    if source:
        rows[step%5+1] = (rng.randint(2,12),rng.randint(0,3),rng.randint(0,3))
    rng.shuffle(rows)
    return rows


class Receiver:
    def __init__(self, doc, mode):
        self.queue = Random(800000+doc)
        self.mode = mode
        self.register = []

    def accept(self, rows):
        # The receiver knows its independent slot reservation and capacity.
        # Release two slots or four. Cancel one and substitute a standby slot.
        order = self.queue.sample(range(len(rows)),len(rows))
        n = 2 if self.mode else 4
        allowed = order[:n]
        allowed[0] = order[-1]
        return sorted(allowed)

    def store(self, doc, selected):
        cost, a, b = selected
        out = (sum(doc), tuple(doc[:a]), tuple(doc[3:3+b]))
        self.register.append(out)
        return out


def choose(rows, allowed, axis, weight, broken):
    def utility(i):
        price, a, b = rows[i]
        reward = (0,a*weight,b*weight)[axis]
        return reward-price
    order = sorted(allowed,key=utility,reverse=True)
    return order[-1] if broken else order[0]


def comparative(history, cost):
    totals = [0,0]
    for e in history:
        x = e.offers[e.chosen]
        if cost:
            price = min(e.offers[i].cost for i in e.accepted)
            if x.cost <= price + 1:
                continue
            cheap = [e.offers[i] for i in e.accepted if e.offers[i].cost == price]
            for j in (1,2):
                totals[j-1] += x[j] > max(k[j] for k in cheap)
        else:
            totals[0] += x.catalog
            totals[1] += x.value
    a,b = totals
    return (1 if a==b==0 else (40 if a==b else 8 if a>b else 32))


def estimate(history, scope, cutoff):
    def infer(rows, **kw):
        return z.infer(rows,scope,cutoff,**kw).phases(closed_trial=True)
    visible = tuple(c for c in history if c.received < cutoff)
    sender = tuple(c._replace(accepted=frozenset(range(len(c.offers)))) for c in visible)
    return (z.TRIPLE, infer(visible[-1:]), comparative(visible,False),
            comparative(visible,True), infer(visible), infer(visible,varying=True),
            infer(visible,errors=1), infer(visible[::2]), infer(sender),
            infer(visible[:3]), infer(visible,loss=0))


def run(case, sid, doc, source, receiver, axis, broken, real_use):
    # Input job id is random and carries no type or label.
    start=now()
    sink=Receiver(case,receiver)
    history=[]
    weight=2+case%6
    previous=Random(892003+case)
    for j in range(6):
        rows = offer(case,source,j)
        allowed = sink.accept(rows)
        selected = choose(rows,allowed,axis,weight,broken and j==2)
        command = rows[selected]
        sink.store(previous.sample(range(100,99999),6), command)
        history.append(z.Commit(sid,j,now(),tuple(z.Option(*x) for x in rows),
                                frozenset(allowed),selected))
    # The final command is always the same, all coordinates authorized.
    final = (3,3,3)
    cutoff = now()
    forecast = estimate(tuple(history),sid,cutoff)
    registered = now()
    first = now()
    response = sink.store(doc, final)
    # Separate local work record. Audit and extra-use jobs may do the same work.
    used = (response[0] if not real_use else
            sum((j+2)*x for j,x in enumerate(response[real_use])))
    finished = now()
    trace = [(n.received, n.offers, sorted(n.accepted), n.chosen) for n in history]
    return ([trace,forecast,start,cutoff,registered,first,finished],
            [doc,sink.register,used,weight])

def study():
    rng = Random(774562)
    plans = []
    for case in range(32):
        doc = rng.sample(range(100,99999),6)
        for source in (0,1):
            for receiver in (0,1):
                for axis in (0,1,2):
                    for mode in ('stable','error','switch','audit'):
                        if mode=='audit' and axis==0:
                            continue
                        action = (axis+1)%3 if mode=='switch' else axis
                        plans.append((case,doc,source,receiver,mode,axis,action))
    rng.shuffle(plans)
    for case,doc,src,rcv,mode,axis,act in plans:
        yield (case,rng.randbytes(16),doc,src,rcv,axis,mode=='error',act),mode


def launch():
    check(not OBS.exists() and not USE.exists())
    incoming,outgoing = [],[]
    code = pins()
    for args,mode in study():
        a,b = run(*args)
        incoming.append(a)
        outgoing.append([args[0],args[3],args[4],mode,args[5],args[7],b])
    check(code==pins())
    hashes={}
    for path,rows in ((OBS,incoming),(USE,outgoing)):
        payload=zlib.compress(json.dumps(dict(code=code,rows=rows),
                                        separators=(',',':')).encode())
        with path.open('xb') as f:
            f.write(payload)
        hashes[path.name]=sha256(payload).hexdigest()
    print(json.dumps(hashes))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    launch()
