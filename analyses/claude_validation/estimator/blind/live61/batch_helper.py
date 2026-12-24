"""Batch recomputation through the frozen blind_windows.predict of the private copy (Codex code).

Run only as a subprocess under python -I -B:
    batch_helper.py LAB_DIR PLAN_FILE OBSERVATIONS_FILE OUT_FILE
LAB_DIR is experiments/article2-attack-state-lab-v02 of the private copy of 1009228. Writes the answers bytes
exactly as predict returns them. Nothing else.
"""
import sys
from pathlib import Path

lab, plan_path, obs_path, out_path = (Path(x) for x in sys.argv[1:5])
sys.path.insert(0, str(lab))
from phase_replay.blind_windows import digest, predict  # noqa: E402

plan = plan_path.read_bytes()
observations = obs_path.read_bytes()
answers = predict(plan, digest(plan), observations)
with out_path.open('xb') as f:
    f.write(answers)
