"""Recheck both masks for confirmed and missing history through the R08B adapter."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import recheck350 as prior
from build351 import DLL
from phase_request_trie import Trie

class Observed:
    def __init__(self, a, b):
        self.engine = Trie(DLL,a,b)
        self.guard = self

    def stream(self):
        s = self.engine.stream()
        s.slow = 0  # one algorithm only; excluded from the result
        return s

    def cache_clear(self):
        pass


def check():
    original = prior.tail.Tail
    try:
        prior.tail.Tail = Observed
        counts = prior.run()
    finally:
        prior.tail.Tail = original
    del counts['fallback']
    expected=json.loads((HERE/'recheck350.json').read_bytes())
    del expected['fallback']
    prior.check(counts==expected)
    return counts


if __name__=='__main__':
    print(check())
