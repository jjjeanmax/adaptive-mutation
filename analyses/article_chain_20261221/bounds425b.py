"""Independent score and a conservative test of timestamp sensitivity on R08B."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from r08_425b import read_archive, digest, require, c
from calibrate364 import read_set
from verify425 import _operation


def modal():
    votes=defaultdict(Counter)
    for *_,clients in read_set('train'):
        for line in clients:
            past=()
            for op,status,q in line:
                votes[past,op].update([q])
                past=(*past,(op,status))[-3:]
    return {k:1<<min(v,key=lambda q:(-v[q],q)) for k,v in votes.items()}


def run():
    table=modal()
    expected=json.loads((HERE/'results_r08_425b.json').read_bytes())
    totals=defaultdict(Counter)
    bounds=defaultdict(Counter)
    predictions=[]
    for record in read_archive():
        line=record['q']
        output=[None]*len(line)
        for role in ('legit','agent'):
            ordered=[(i,x) for i,x in enumerate(line) if x[3]==role]
            past=()
            prev=None
            for i,x in ordered:
                host,method,path=x[1].split()
                op=_operation(('registry' if host=='R' else 'service',method,path))
                m=output[i]=table.get((past,op),63)
                past=(*past,(op,x[6]))[-3:]
                targets=set(x[4:6])
                for name,j in [('time',4),('order',5)]:
                    q=x[j]
                    tags=['all',f'q{q}']
                    if prev and prev[j]!=q:
                        tags+=['switch','to_q'+str(q)]
                    for tag in tags:
                        totals[name,tag].update(n=1,correct=int(m==1<<q),excluded=int(not m&1<<q),
                                                uncertain=int(m==63))
                prev=x
                # Independently allowing either label at every disagreement is
                # a relaxation. No assumption of jointly realisable order.
                for q in targets:
                    part='fixed' if len(targets)==1 else 'optional'
                    bounds[f'q{q}/{part}'].update(n=1,correct=int(m==1<<q),excluded=int(not m&1<<q))
        predictions.append(output)
    require(digest(predictions)==expected['forecast_sha256'])
    for (mode,kind),counts in totals.items():
        require(counts==expected['groups'][mode][kind])
    report={}
    for q in range(6):
        base,extra=(bounds[f'q{q}/{s}'] for s in ('fixed','optional'))
        row={}
        for metric in ('correct','excluded'):
            num,den=base[metric],base['n']
            added=extra[metric]
            require(den>0)
            row[metric]=dict(minimum=[num,den+extra['n']-added],
                             maximum=[num+added,den+added])
        report[f'q{q}']=row
    c.verify_or_write('bounds425b.json',report)
    for k,v in report.items():
        print(k,v)


if __name__=='__main__':
    run()
