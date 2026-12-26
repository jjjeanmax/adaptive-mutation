"""One serial timing of the fixed local replay, not an end-to-end delay."""
from pathlib import Path
import sys
import predict197 as p

SEAL = '4a3040024c4debb29745beb6d58dca191b6ad8698827bcdd1f6c33172d6b558a'


def measure(root):
    p.check(p.digest(p.HERE/'sealed197.json') == SEAL)
    expected = p.c.read('sealed197')
    p.check(expected['pins'] == p.pins())
    trial = p.forecasts(root, measurement=True, expected=expected)
    return dict(trial, script=p.digest(Path(__file__)), forecasts=SEAL)


if __name__ == '__main__':
    p.check(sys.argv[2:]==['--write'] and not (p.HERE/'times197.json').exists())
    p.save('times197', measure(Path(sys.argv[1])), sys.argv[2:])
