"""Build the assignment ledger from archived delivery order only. No injected errors."""
import sys
from pathlib import Path
from hashlib import sha256
sys.path.insert(0,str(Path(__file__).resolve().parent))
import parallel109 as p
from verify109 import ordered
from phase_order_match import Order


def assignment(n,pair):
    # Stable merge of two timelines. Keys are local to the session.
    a,b=([e['received_s'] for e in row['events'] if e['received_s']<24] for row in pair)
    a.sort()
    b.sort()
    ledger=[[] for _ in range(477)]
    i=j=0
    cut=0
    while i<len(a) or j<len(b):
        k=0 if j==len(b) or (i<len(a) and a[i]<=b[j]) else 1
        t=a[i] if k==0 else b[j]
        while t>=(4+cut)/20:
            cut+=1
        ledger[cut].append(Order(f's{n:011d}',p.LANES[k],1,cut+4,str(i+j)))
        i+=k==0
        j+=k==1
    return ledger


def pin(ledger):
    return sha256(b''.join(p.pack(row) for row in ledger)).hexdigest()


def roster(root):
    values=[pin(assignment(i,pair)) for i,pair in enumerate(ordered(root))]
    p.require(len(values)==108,'ledger')
    return values


if __name__=='__main__':
    pins=roster(Path(sys.argv[1]))
    with (p.HERE/'orders110_result.json').open('xb') as f:
        f.write(p.pack(pins))
    print(len(pins))
