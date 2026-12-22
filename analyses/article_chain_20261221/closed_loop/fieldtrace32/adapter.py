"""Enrolled laboratory modules only."""
from pathlib import Path
import sys
BASE = Path(__file__).resolve().parent
sys.path.insert(0,str(BASE if (BASE/'observe.py').exists() else BASE.parent/'sender'))

from observe import AGE, PHASES, wire
from workflow_phase_review.task_field_trace import RULES, accept, coordinate, predict

FAULTS = ('intact','equal','missing','peer','wrong','common','loss','switch')
