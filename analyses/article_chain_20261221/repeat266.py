"""What if the opening is not the first one? Retrospective risk control only."""
from pathlib import Path
import json
import sys
from unittest.mock import patch

import capture266 as live
from capture266 import old,a,base,check,verify_or_write,pack
from phase_request_opening_series import OpeningSeries

DEST = live.HERE/'repeat266.json'
LOCK = 'ae64d53d9f4c5429b1c7643b3d95ebfd42c6f0e5c434593ddcdd31adfd6501bb'


class AnotherOpening(OpeningSeries):
    def _commit(self):
        # Permit a later opening, except after an observed access denial.
        # Always withhold support for a known scoped retry from 265R.
        prior = self._registrations[:]
        self._posted = [False,False]
        super()._commit()
        for lane,c in enumerate(self._initial):
            if c is None:
                continue
            if (prior[lane] and prior[lane].retry and prior[lane].scoped
                    or self._registrations[lane] and self._registrations[lane].scoped):
                self._initial[lane] = None


def capture(root):
    check(a.c.digest(live.DEST)==LOCK and a.c.digest(old.DEST)==live.FROZEN)
    tree = live.CompletionModel(json.loads(old.p.f.MODEL.read_bytes()))
    rules = live.format262.table()
    saved = json.loads(old.DEST.read_bytes())['records']
    runs = {}
    with patch.object(old,'RoutineChain',AnotherOpening):
        for i,rec in enumerate(a.ARCH.m.source(root)):
            for mode in ('clean','both_bursts/0'):
                key = f'{i}/{mode}'
                runs[key] = pack(old.replay(rec,i,mode,tree,rules),saved[key])
    check(len(runs)==24)
    return dict(pins=live.pins(),records=runs,program=a.c.digest(Path(__file__)),
                plan=a.c.digest(live.HERE/'PLAN266C.md'),corporate=None,delivery=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
