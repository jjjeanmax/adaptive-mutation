"""Partition recorded arrival failures by measured boundary on the executor clock."""
from pathlib import Path
import json
from timing70 import read,check
from compare70 import percentile

HERE=Path(__file__).parent


def partition():
    plan=json.loads(read('full','plan.json'))
    recv=iter(map(json.loads,read('full','receiver.jsonl').splitlines()))
    rows=[]
    for i,line in enumerate(read('full','observed.jsonl').splitlines()):
        e=json.loads(line)
        j=plan['lanes'][i]
        r=[next(recv),next(recv)][j]
        m=e['updates'][j]
        ts=[r['opened'],r['start'],r['read'],m['actual']['at'],m['receipt'],m['issued'],m['received']]
        check(e['index']==i and r['attempt']==m['actual']['attempt'] and ts==sorted(ts))
        rows.append((ts,r['committing'],r['finish'],plan['plan'][i][2],r['prepared']['at']))
    check(len(rows)==2880 and next(recv,None) is None)
    out={}
    for size in [0,1,32]:
        sub=[r for r in rows if not size or r[3]==size]
        value=dict(n=len(sub),ready=sum(ts[1]>prep for ts,c,f,_,prep in sub))
        for cut in [1,2]:
            value[['commit','end'][cut-1]]=[sum(b[0][i]<b[cut] for b in sub) for i in range(7)]
        for i,k in enumerate(['read','result','dequeue','compute','delivery'],2):
            value[k]=percentile(ts[i]-ts[i-1] for ts,c,f,s,p in sub)
        out[str(size)]=value
    return out


if __name__=='__main__':
    data=partition()
    check(json.loads((HERE/'partition.json').read_bytes())==data)
    print(data['0'])
