"""Inputs and constants for two local workers, no private reference arguments."""
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))

from observe import AGE, LAB, PHASES, wire
from workflow_phase_review.task_live_object import decide, estimate

FAULTS = ('intact','alias','replace','copies','missing','disagree','registration',
          'wrong_anchor','no_anchor','all_wrong','operation','peer')
STEPS = ('list','right','find','zone','save')
