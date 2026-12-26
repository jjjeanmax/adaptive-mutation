"""Evaluate without refitting. Use identical checks and denominators in both trials."""
from pathlib import Path
import sys
import predict202b as spec
from score202 import evaluate, save

SEAL = '8500951052c757ee9bac658bbb215619f51b2201b851d0658c9f25d356e4c339'


if __name__ == '__main__':
    report = evaluate(*map(Path,sys.argv[1:3]),spec=spec,stem='sealed202b',seal=SEAL)
    save('score202b',report,sys.argv[3:])
