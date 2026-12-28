"""Retrospective formal evidence with deterministic closed conditions."""
from capture263b import HERE, LAB, Path, check, sha, save, inputs, m
import phase_request_owner_conditions as ext
import json
import sys

DEST = HERE/'forecasts263c.json'


def capture(folder):
    pins = (Path(__file__),Path(m.__file__),Path(ext.__file__),HERE/'PLAN263C.md',
            LAB/'phase_request_demand_assignment.py',HERE/'capture263b.py')
    rows = []
    for text in inputs(folder,'test'):
        row = json.loads(text)
        rows.append([sha(text.encode()),[
            ext.scoped(row,complete=True),ext.scoped(row,complete=True,with_context=False),
            ext.scoped(row,complete=False)]])
    return dict(arms=['resolved','without_context','incomplete'],rows=sorted(rows),
                pins={p.name:sha(p.read_bytes().replace(b'\r\n',b'\n')) for p in pins},
                retrospective=True)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(save(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
