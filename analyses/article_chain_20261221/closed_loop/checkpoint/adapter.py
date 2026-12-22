"""Protocol constants and imports shared by collector and replay."""
from pathlib import Path
import sys

BASE = Path(__file__).resolve().parent
if (BASE/'observe.py').exists():
    sys.path.insert(0,str(BASE))
else:
    sys.path.insert(0,str(BASE.parent/'sender'))

from observe import AGE, LAB, PHASES, wire
from workflow_phase_review.task_checkpoint import at_use, estimate

FAULTS = ('intact','no_order','no_ownership','bad_order','bad_ownership','both','late','registry')
MODES = ('passive','checkpoint')
