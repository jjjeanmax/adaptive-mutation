"""Only time-bounded receiver observations. No private job labels."""
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))

from observe import AGE, LAB, PHASES, wire
from workflow_phase_review.task_authority import deliver, assess, RULES

FAULTS = ('intact','anchor','service','common','missing','foreign','stale','broad',
          'delegate','unreported','extra','extra_broad')
STEPS = ('list','right','find','zone','save')
