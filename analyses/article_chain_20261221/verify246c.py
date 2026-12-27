"""Paired exploratory rerun after discovering the transfer-status ambiguity."""
from collections import Counter
import json
from pathlib import Path
import sys
from unittest.mock import patch
from score246 import HERE, a, ARMS, MODES, check, verify_or_write, cap, sealed, LOCK
import phase_request_post_open_confirmed as strict

OUT = HERE/'verify246c.json'


def verify(folder,root):
    original = sealed()
    # Local, single-process diagnostic. Use the same change for learning,
    # validation, serial histories and alternatives with uncertain ownership.
    with patch.object(cap,'Attempt',strict.Attempt), patch.object(cap,'record',strict.record):
        new = cap.capture(folder,root)
    check(new['records'].keys()==original['records'].keys())
    groups = {}
    changed = {}
    for key,item in new['records'].items():
        part,i,mode = key.split('/')
        cell = groups.setdefault(part+'/'+mode,Counter())
        before = cap.unpack(original['records'][key])
        after = cap.unpack(item)
        diffs = []
        for j,(b,c) in enumerate(zip(before,after,strict=True)):
            check(b[0]==c[0])
            cell['n'] += 1
            if b!=c:
                diffs.append([j,b,c])
                cell['any'] += 1
                for arm,x,y in zip(ARMS,b,c,strict=True):
                    cell[arm]+=int(x!=y)
        if diffs:
            changed[key]=diffs
    return dict(seal=LOCK,script=a.c.digest(Path(__file__)),variant=a.c.digest(Path(strict.__file__)),
                models=new['models'],matching_models={m:new['models'][m]==original['models'][m] for m in MODES},
                groups=groups,changed=changed,corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,verify(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
