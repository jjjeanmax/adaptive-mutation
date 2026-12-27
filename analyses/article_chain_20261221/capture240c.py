"""Freeze the same five conditional arms after adding the prior-key guard."""
from pathlib import Path
import sys
from unittest.mock import patch

import capture240 as cap
from guard240 import Session

DEST = cap.HERE/'forecasts240c.json'


def sealed(root):
    with patch.object(cap, 'Session', Session):
        cols,counts = cap.collect(root)
    result = cap.seal(cols,counts)
    for path in (Path(__file__), cap.HERE/'guard240.py', cap.HERE/'PLAN240C.md'):
        result['pins'][path.name] = cap.a.c.digest(path)
    return cols, result


if __name__=='__main__':
    cap.check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(cap.verify_or_write(DEST,sealed(Path(sys.argv[1]))[1],len(sys.argv)==3))
