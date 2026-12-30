"""What makes the work-interval hypothesis wrong? No personal fields in the report."""
from collections import Counter
import json
from hashlib import sha256
import sys
import time
from pathlib import Path
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from bpi352 import applications, FILE, SEAL, SENT, METHODS, check


def audit():
    raw=FILE.read_bytes()
    check(json.loads(SEAL.read_bytes())['sha256']==sha256(raw).hexdigest())
    stream=iter(json.loads(zlib.decompress(raw)))
    counts=Counter()
    for i,(_,trace) in enumerate(applications()):
        prev=None
        for t,op,u,ref,_ in trace:
            if op not in SENT:
                continue
            trial=next(stream)
            same=prev==(op,u)
            prev=op,u
            if not same:
                continue
            prefix=[r for r in trace if r[0]<t]
            sends=[r for r in prefix if r[1] in SENT]
            versions={sha256(r[3]).hexdigest():r[3] for r in prefix if r[1]=='O_Created'}
            born={r[3]:r for r in prefix if r[1]=='O_Create Offer'}
            for (missing,out),removed in zip(trial[1:],sends,strict=True):
                check(missing)
                answers={n:versions.get(h) for n,h in zip(METHODS,out,strict=True)}
                counts['n']+=1
                if answers['D'] is not None:
                    check(answers['D']==ref)
                    continue
                chosen=answers['W']
                if chosen is None:
                    continue
                ok=chosen==ref
                key='right/' if ok else 'wrong/'
                counts[key+'total']+=1
                counts[key+'chooses_lost']+=chosen==removed[3]
                counts[key+'chosen_after_true']+=born[chosen][0]>born[ref][0]
                counts[key+'true_creator_same']+=born[ref][2]==u
                counts[key+'lost_creator_same']+=born[removed[3]][2]==u
                counts[key+'seen_without_last_work']+=answers['hidden']==chosen
                counts[key+'also_author']+=answers['author']==chosen
                counts[key+'also_boundary']+=answers['boundary']==chosen
                counts[key+'also_latest']+=answers['last']==chosen
                counts[key+'also_earliest']+=answers['first']==chosen
        if i%100==0:
            time.sleep(.025)
    check(next(stream,None) is None and counts['n']==5216 and counts['wrong/total']==1)
    return counts


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    p=Path(__file__).with_suffix('.json')
    data=(json.dumps(audit(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with p.open('xb') as f:
            f.write(data)
    check(data==p.read_bytes())
    print(sha256(data).hexdigest())
