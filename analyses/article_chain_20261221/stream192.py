"""Run 186 and the shadow estimates from live inputs, without forecast masks."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import sys

import observe192
import replay186 as original
from replay186 import c, recent, review
import score192b as control
from predict192 import m, pack, digest, HERE, check, read, save


def replay(groups,tape,lost,raw):
    state = observe192.Tasks(0)
    scope = review.observation.wire.Scope('s','batch',1)
    output = {}
    seen = set()
    flushes = 0

    class Writer:
        def write(self,line):
            row = json.loads(line)
            variants = row['shadow']
            rid = row['request']
            check(row['bound'] and rid not in output and variants['base']==row['mask'])
            output[rid] = tuple(variants[k] for k in observe192.Answers._fields)

        def flush(self):
            nonlocal flushes
            flushes += 1

    def feed():
        sent = 0
        for line in original.inputs(groups,tape,lost,'recover_repeat'):
            if 'calls' in line:
                check(flushes==sent)
                for x,(_,item,_) in zip(line['calls'],groups[sent][1],strict=True):
                    if 'resource' not in x:
                        owner = state.states.get(scope)
                        past = owner.windows.get(x['before'],()) if owner else ()
                        x['repeated'] = item.query.resource in recent(past,x['service'])
                sent += 1
            else:
                check(sent==flushes)
                rows = []
                for p,item,link in groups[sent-1][1]:
                    req = item.query.request
                    check(req in output and req not in seen and raw[p][1][0]==req)
                    seen.add(req)
                    # Only now release completed service results, except losses.
                    if lost[p]:
                        continue
                    after,status = raw[p][2]
                    check(link.after==after)
                    rows.append(dict(request=req, after=after, received=line['at']+1,
                                     status=status))
                line['results'] = rows
            yield pack(line)+b'\n'

    _,n = observe192.run(feed(),Writer(),0,task_type=lambda _:state)
    check(n==flushes==len(groups) and not state.retired and len(output)==len(raw)==len(seen))
    return [output[row[1][0]] for row in raw]


def verify(root):
    check(digest(HERE/'held192.json')==control.SEAL and review.profile()==review.PIN)
    expected = read('held192')
    check(expected['pins']==control.held.pins())
    # Only use the pre-existing local read receipts. No labels or return
    # times are passed to the observer and no production delay is inferred.
    tally = {mode:Counter() for mode in m.MODES}
    verified = set()
    runs = list(m.source(root))
    for i,tag,groups,tape,_,_,lost in original.saved.verified(root):
        if not tag.endswith('/256'):
            continue
        mode = tag.split('/')[0]
        key = f'r08b/{mode}/{i}'
        check(key not in verified)
        raw = m.incoming(runs[i])
        groups = list(groups)
        answers = replay(groups,tape,lost,raw)
        check([len(answers),0,sha256(pack(answers)).hexdigest()]==expected['records'][key])
        verified.add(key)
        tally[mode].update(groups=len(groups),answers=len(answers),
                           status_hidden=sum(lost),runs=1,
                           distinct=sum(len(set(x))>1 for x in answers))
    check(len(verified)==36)
    return dict(seal=control.SEAL,verified=tally,clock='logical_only',
                pins={f.name:digest(f) for f in (Path(__file__),HERE/'observe192.py')})


if __name__=='__main__':
    save('stream192',verify(Path(sys.argv[1])),sys.argv[2:])
