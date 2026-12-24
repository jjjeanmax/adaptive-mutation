"""Stub replacing the archive-dependent module; only names imported by limits86."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
P = HERE
GRID = [i*.2 for i in range(1,121)]
PROFILES = ('nominal','higher_legit','slower_agent')
PHASES = range(6)
LIMIT = 250_000_000
def check(ok,message):
    if not ok: raise ValueError(message)
def _na(*a,**k): raise RuntimeError('archive access stubbed out')
read = write = timeline = runs = _na
