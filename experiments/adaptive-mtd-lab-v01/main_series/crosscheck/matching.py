"""Check written by the independent reviewer of the executor: a1exec.match_points against exhaustive maximum matching on small random cases."""
import sys, random, itertools
from pathlib import Path
sys.dont_write_bytecode = True
ART = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ART / "executor")]
import a1exec

def brute(intervals, points):
    best = 0
    n, m = len(intervals), len(points)
    def rec(i, used, size):
        nonlocal best
        if size + (n - i) <= best: return
        if i == n:
            best = max(best, size); return
        lo, hi, key = intervals[i]
        for j in range(m):
            if j not in used and points[j][1] == key and lo <= points[j][0] <= hi:
                rec(i + 1, used | {j}, size + 1)
        rec(i + 1, used, size)
    rec(0, frozenset(), 0)
    return best

rng = random.Random(7)
bad = 0
for case in range(4000):
    n = rng.randint(1, 6); m = rng.randint(0, 7)
    intervals = []
    for _ in range(n):
        a = rng.randint(0, 30); intervals.append((a, a + rng.randint(0, 12), rng.choice("AB")))
    points = [(rng.randint(0, 40), rng.choice("AB")) for _ in range(m)]
    pairs, free, lost = a1exec.match_points(intervals, points)
    for ii, pi in pairs:
        assert intervals[ii][2] == points[pi][1] and intervals[ii][0] <= points[pi][0] <= intervals[ii][1]
    assert len({ii for ii, _ in pairs}) == len(pairs) == len({pi for _, pi in pairs})
    if len(pairs) != brute(intervals, points):
        bad += 1
print("cases 4000, greedy smaller than the maximum matching in", bad)
