"""Hold the four original, frozen prediction streams fixed and change evaluation unit."""
import json
from pathlib import Path
import sys
from score302 import Matrix, ARMS, PIN, SEAL, HERE, must, u, project, roster

DEST = HERE/'control303.json'


def run(cache,name,meta):
    path = cache/(name+'-calls.jsonl')
    must(u.digest(path)==meta['signature'])
    labels = roster(project(cache,name,'reference'))
    records = {}
    files = Matrix()
    combined = Matrix()
    allpairs = Matrix()
    with path.open('rb') as f:
        for line in f:
            r = json.loads(line)
            t,day,sid,actor,svc,op,obj,arg = r[0]
            if sid not in labels:
                continue
            owner,d,y = labels[sid]
            must(owner==actor and d==day)
            if y:
                records.setdefault((actor,svc,op,obj,arg),[]).append(r)
    with path.open('rb') as f:
        for line in f:
            r = json.loads(line)
            t,day,sid,actor,svc,op,obj,arg = r[0]
            if sid not in labels or labels[sid][2]:
                continue
            seq = records.get((actor,svc,op,obj,arg))
            if seq:
                t = seq.pop(0)
                allpairs.pair(r,t)
                if op=='read_file':
                    combined.pair(r,t)
                    if svc=='owncloud':
                        files.pair(r,t)
    must(allpairs.export()['result']==json.loads((HERE/'scores302.json').read_bytes())['data'][name]['exact']['result'])
    return dict(text=combined.export()['result'],own=files.export()['result'])


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']) and u.digest(SEAL)==PIN)
    doc = json.loads(SEAL.read_bytes())
    summary = {k:run(Path(sys.argv[1]),k,v) for k,v in doc['files'].items()}
    for key in ('text','own'):
        print(key, {arm:[sum(r[key][arm][k] for r in summary.values()) for k in
                              ('n0','tp','fp','correct_both','reversed')] for arm in ARMS})
    raw = json.dumps(dict(program=u.digest(Path(__file__)),capture=PIN,data=summary),sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]==['--write']:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            f.write(raw)
    must(DEST.read_text('utf8')==raw)
