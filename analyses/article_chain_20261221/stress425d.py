"""Sensitivity to the position of missing observations in a three-call history.

Only an offline diagnostic. The same labelled observation appears in
different conditions. Counts from different conditions must not be added.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from short424c import train, records, c, require
from phase_partial_history425 import PartialHistory


def score():
    tables,_,sig=train()
    require(sig==json.loads((HERE/'seal425c.json').read_bytes())['tables'])
    full=PartialHistory(tables['3/mode'],tables['3/union'])
    summary=defaultdict(Counter)
    cache={}
    for (name,key,work),(s,t,truth) in zip(records(),records(True),strict=True):
        require((name,key)==(s,t))
        for side,(line,labels) in enumerate(zip(work,truth,strict=True)):
            past=()
            for i,((_,op,code),q) in enumerate(zip(line,labels,strict=True)):
                if i>=3:
                    tags=['all',name,f'q{q}']
                    if not side:
                        tags+=['routine']
                    if labels[i-1]!=q:
                        tags+=['switch']
                    if (past,op) not in cache:
                        masks=[]
                        for bits in range(8):
                            # Bit zero removes the most recent completed operation.
                            cursor=full.cursor()
                            for pos,(p,status) in enumerate(past):
                                if not bits & (1<<(2-pos)):
                                    cursor.issue(pos,p)
                                    cursor.finish(status)
                            mask=cursor.issue(3,op)
                            masks.append(mask)
                        cache[past,op]=masks
                    masks=cache[past,op]
                    bit=1<<q
                    for bits,m in enumerate(masks):
                        yes=m==bit
                        wrong=not m&bit
                        old=masks[0]
                        for tag in tags:
                            summary[f'{bits:03b}/{tag}'].update(n=1,correct=int(yes),excluded=int(wrong),
                                new=int(wrong and bool(old&bit)),removed=int(not wrong and not old&bit))
                past=(*past,(op,code))[-3:]
    for k in range(8):
        item=summary[f'{k:03b}/all']
        require(item['n']==summary['000/all']['n'])
        require(item['excluded']==summary['000/all']['excluded']+item['new']-item['removed'])
        print(f'{k:03b}',item,summary[f'{k:03b}/switch'])
    c.verify_or_write('stress425d.json',dict(tables=sig,groups=summary))


if __name__=='__main__':
    score()
