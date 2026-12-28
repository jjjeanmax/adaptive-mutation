"""Read formal inputs, independently of labels or paired cases."""
from capture263 import HERE, FILES, LAB, RELEASE, save, check, sha
from pathlib import Path
import json
import sys
import phase_request_owner_relation as m

DEST = HERE/'forecasts263b.json'
ARMS = ('literal','resolved','without_temporary','incomplete')


def pins():
    paths = (HERE/'PLAN263B.md', Path(m.__file__), Path(__file__), HERE/'capture263.py',
             LAB/'phase_request_demand_assignment.py')
    return {f.name:sha(f.read_bytes().replace(b'\r\n',b'\n')) for f in paths}


def inputs(folder, split):
    raw = (folder/(split+'.jsonl')).read_bytes()
    check(sha(raw)==FILES[split])
    for line in raw.splitlines():
        r = json.loads(line)
        if r['track']=='native':
            yield r['input']


def capture(folder):
    rules = pins()
    forecasts = []
    for text in inputs(folder,'test'):
        row = json.loads(text)
        answers = [m.relation(row,complete=True,literal=True),
                   m.relation(row,complete=True),
                   m.relation(row,complete=True,temporary=False),
                   m.relation(row,complete=False)]
        forecasts.append([sha(text.encode()),answers])
    check(len(forecasts)==1215 and pins()==rules)
    return dict(pins=rules, files=FILES, release=RELEASE,
                arms=ARMS, rows=sorted(forecasts), corporate=None, measured_receipt=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(save(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
