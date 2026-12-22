"""Offline and live imports for the repeated study."""
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))

from observe import AGE, PHASES, wire
from workflow_phase_review.task_bound_product import RULES, consume, coordinate, estimate, update

FAULTS = ('intact','derived','mandate','common')
