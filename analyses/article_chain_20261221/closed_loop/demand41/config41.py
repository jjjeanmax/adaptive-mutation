"""Shared limits and locked factors."""
from pathlib import Path
import sys

HERE41 = Path(__file__).resolve().parent
if not (HERE41/'policy40.py').exists():
    sys.path.insert(0,str(HERE41.parent/'request40'))
from policy40 import AGE, PHASES, MODES as OLD, wire

EXTRA = ('missing_need','foreign_need','false_need','false_read','switch_after')
MODES = OLD + EXTRA


def previous_mode(mode):
    if mode not in MODES:
        raise ValueError('unregistered condition')
    return mode if mode in OLD else 'clean'
