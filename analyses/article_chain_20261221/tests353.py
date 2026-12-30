"""Local serial regression tests for the three archived replay extensions."""
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0]=[str(LAB/'tests'),str(LAB),str(HERE)]
if __name__=='__main__':
    tests=unittest.defaultTestLoader.loadTestsFromNames([
        'test_phase_request_observed_kind','test_phase_request_demand_map',
        'test_phase_request_batch_version','check353'])
    if not unittest.TextTestRunner().run(tests).wasSuccessful():
        raise SystemExit(1)
