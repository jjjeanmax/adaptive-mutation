"""Compare predictions only after sealing. Preserve every original membership."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib
from hashlib import sha256
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import bpi352 as b
from bpi352 import check


def audit():
    pin = json.loads(b.SEAL.read_bytes())
    raw = b.FILE.read_bytes()
    check(pin==dict(files=b.pins(), sha256=sha256(raw).hexdigest(), source=b.PIN))
    forecast = json.loads(zlib.decompress(raw))
    result = defaultdict(Counter)
    cohort = []

    def add(part, row, truth):
        for method, answer in zip(b.METHODS, row, strict=True):
            result[part+'/'+method].update(n=1, correct=answer==truth,
                wrong=answer not in (truth,None), unknown=answer is None,
                added=answer==truth and row[0] is None)
    for (t,same,truth),trial in zip(b.rows(True), forecast, strict=True):
        check(not trial[0][0] and all(x[0] for x in trial[1:]))
        intact=trial[0][1]
        add('all/complete',intact,truth)
        if same:
            check(len(trial)>1)
            cohort.append((t,truth,intact,[x[1] for x in trial[1:]]))
    cohort.sort(key=lambda x:x[0])
    split=cohort[len(cohort)//2][0]
    for t,truth,intact,affected in cohort:
        for group in ('matched','earlier' if t<split else 'later'):
            add(group+'/complete',intact,truth)
            for row in affected:
                add(group+'/loss',row,truth)
            for j,method in enumerate(b.METHODS):
                r = [x[j] for x in affected]
                result[group+'/robust/'+method].update(n=1,
                    correct=all(v==truth for v in r),
                    any_error=any(v not in (None,truth) for v in r),
                    also_complete=intact[j]==truth and all(v==truth for v in r))
    prev = json.loads((HERE/'bpid349.json').read_bytes())['results']
    for group, key in [('all/complete','all/intact'),('matched/complete','matched/intact'),
                       ('matched/loss','matched/lost_sent')]:
        v=result[group+'/D']
        check(dict(n=v['n'],correct=v['correct'],wrong=v['wrong'],multi=v['unknown'])==
              prev[key+'/closed'])
    for part,old in [('matched','all'),('earlier','first'),('later','last')]:
        check(result[part+'/robust/D']['correct']==prev[old+'/stable']['lost_sent_closed'])
        check(result[part+'/loss/D']['correct']==prev[old+'/by_loss']['closed'])
    return result


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    dest=HERE/'results352.json'
    data=(json.dumps(audit(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with dest.open('xb') as f:
            f.write(data)
    check(dest.read_bytes()==data)
    print(sha256(data).hexdigest())
