"""Preserve original scoring, add end-to-end processing cost and a stricter clock."""
from base64 import b64decode
from collections import defaultdict
import json
from pathlib import Path
import sys
from unittest.mock import patch
import zlib

import live265 as candidate
import score264b as before
import score264 as ref
from score264 import t, a, HERE, check, MODES, earlier, run

DEST = HERE/'score265.json'
LOCK = '908f54c5d9ba0bae31ca80609e4d59dcd28b2c9757804fd9fc8dd77cc56fa644'


def read():
    check(a.c.digest(candidate.DEST)==LOCK)
    data = json.loads(zlib.decompress(b64decode(candidate.DEST.read_bytes().strip(),validate=True)))
    check(data['pins']==run.pins() and data['variant']==candidate.pins())
    check(data['original_delivery'] is data['corporate'] is None)
    check(data['verified']['n']==6088*49)
    return data


def comparison(archive):
    for i,mode,size,prior,deadlines in before.comparison(before.read()['runs']):
        key = f'{i}/{mode}/{size}'
        rows = list(run.unpack(archive.pop(key)))
        check([r[-3] for r in rows]==[x[-3] for x in prior])
        yield i,mode,size,rows,[(*limits,r[0],r[1])
                                for limits,r in zip(deadlines,prior,strict=True)]
    check(not archive)





def costs(rows):
    out = defaultdict(lambda:defaultdict(list))
    for i in range(12):
        for mode in MODES:
            for cls in ('ContinuationHistory','Incremental'):
                tag = f'{mode}/{cls}'
                for x,y in rows.pop(f'{i}/{tag}'):
                    check(min(x,y)>=0)
                    out[tag]['estimate'].append(x)
                    out[tag]['closure'].append(y)
                    out[tag]['both'].append(x+y)
    check(not rows and all(len(s['both'])==6088 for s in out.values()))
    return {k:{name:dict(total_ns=sum(vals),**earlier.prev.describe(vals))
               for name,vals in v.items()} for k,v in out.items()}


def score(root):
    data = read()
    timing = {}
    check(before.LOCK==candidate.PREVIOUS)
    for name,entry in data['runs'].items():
        rows = list(run.unpack(entry))
        part = timing.setdefault(name.split('/',1)[1],defaultdict(list))
        for row in rows:
            left,right,arrived,ready,issued,use,end,received,use2,end2,back,mask,here,there = row
            part['active_at_issue'].append(int(arrived<issued<ready))
            part['active_at_count'].append(int(arrived<end2<ready))
            part['before_start'].append(int(end2<=arrived))
            part['before_start_ok_time'].append(int(end2<=arrived and end2<min(ready,left,right,run.LIMIT)))
            part['running'].append(ready-arrived)
            part['delivery'].append(received-issued)
            part['to_counter'].append(end2-issued)
    overlap = {name:{k:sum(v) if k.startswith(('active','before')) else earlier.prev.describe(v)
                    for k,v in c.items()} for name,c in timing.items()}
    with patch.object(ref,'evidence',lambda:comparison(data['runs'])):
        current = ref.score(root)
    prior = json.loads(ref.DEST.read_bytes())
    for key,calls in current['calls'].items():
        for name,value in calls.items():
            previous = prior['calls'][key][name]
            for field in ('n','excluded','unknown','correct'):
                check(value[field]==previous[field])
    check(current['archive_changes']==prior['archive_changes'])
    return current | dict(seal=LOCK,scorer=a.c.digest(Path(__file__)),
                          overlap=overlap,source=before.LOCK,checks=data['verified'],costs=costs(data['profile']))


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(t.verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
