"""One-way observations. No inference-time identity aside from local channel index."""
from decimal import Decimal
from pathlib import Path
import random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import inputs308 as x
from phase_client_receipts import ReceiptHistory

HERE, LAB, check = x.HERE, x.LAB, x.check
WEIGHTS = HERE/'trained313.json'
ARMS = ('joined','all','blind','receipts')
FILES = ['inputs313.py','fit313.py','PLAN313.md','fit306.py','inputs308.py',
         'inputs307.py','inputs306.py','score135.py','prepare135.py','ownership108.py',
         '../../experiments/article2-attack-state-lab-v02/phase_client_receipts.py',
         '../../experiments/article2-attack-state-lab-v02/phase_lane_links.py',
         '../../experiments/article2-attack-state-lab-v02/phase_lane_forecast.py',
         '../../experiments/article2-attack-state-lab-v02/phase_gaps.py',
         '../../experiments/article2-attack-state-lab-v02/phase_replay/gaps_fit.py']


def prepare(src, offset):
    row = x.adapter(src, offset)
    known = {(a,s): (f,status,lost) for s,a,m,f,status,lost,*_ in row['calls']}
    check(len(known) == len(row['calls']))
    ends = [-1,-1]
    replies = []
    for i,c in enumerate(sorted(src['clients'],key=lambda c:c['time_s'])):
        a = row['slots'][c['actor']]
        s = round(Decimal(str(c['time_s']))*10**9 - Decimal(str(c['latency_ms']))*10**6)
        f = round(x.v.clock(c['time_s'])/x.UNIT)
        lost = (i+offset)%10 == 0
        check(ends[a] < s < f)
        ends[a] = f
        match = known.pop((a,s), None)
        check(match is None or match==(f,c['status'],lost))
        replies.append((f,a,s,c['status'],lost,match is not None))
    check(not known)
    row['replies'] = replies
    return row


def rows(root, part):
    offsets = random.Random(30601)
    for src in x.records(root,part):
        yield prepare(src,offsets.randrange(10))


def wire(row, mode):
    check(mode in x.MODES)
    events = []
    for j,(s,a,m,f,status,lost,*_) in enumerate(row['calls']):
        events.append(((s,0,a,m,int(not (lost and mode=='full_loss')),0),j))
    for f,a,s,status,lost,joined in row['replies']:
        if mode=='clean' or not lost:
            # matched flag only suppresses events in the paired negative control
            events.append(((f,1,a,s,status,int(joined)),None))
    return sorted(events)


def state():
    return [[ReceiptHistory() for _ in range(2)] for _ in ARMS]


def step(lanes, event):
    t,k,a,v,w,joined = event
    if k:
        for i,pair in enumerate(lanes):
            if i or joined:
                pair[a].returned(t,v,w)
        return None
    return [pair[a].enter(t,v,retain=bool(w) and i!=3,methods=i<2)
            for i,pair in enumerate(lanes)]


def pins():
    return {f:x.sha(HERE/f) for f in FILES}
