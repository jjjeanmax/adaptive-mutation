"""Isolated guest for the preregistered second revision series."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import eve_revision_peer as guest


def select(task,grants):
    block = task['index']//81
    phase = task['phase']
    if block in (0,1,3,5):
        return original(task,grants)
    rows = [grants[-1]]*2
    if block==2 and len(grants)==3:
        field = (int(task['lag']=='value') if phase=='q0' else int(phase=='q5'))
        rows[field] = grants[0]
    elif block==4 and len(grants)>1 and phase!='q0':
        rows[int(phase=='q5')] = grants[-2]
    return tuple(rows)


original = guest.selection
if __name__=='__main__':
    guest.base.check(len(sys.argv)==2 and sys.argv[1] in guest.FIELDS)
    guest.selection = select
    guest.serve(sys.argv[1])
