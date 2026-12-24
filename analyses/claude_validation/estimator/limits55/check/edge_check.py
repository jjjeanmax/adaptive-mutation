"""Hand-made edge cases for limits86 and one counter-example outside the leader-only family."""
import sys
sys.path.insert(0, '.')
from limits86 import limits, assess, diagnose  # noqa: E402

perfect = lambda q, n: [(q, q, .99, True)] * n  # noqa: E731
rest = [r for q in range(1, 6) for r in perfect(q, 20)]

# 1. Rounding of K and of the 5 % limit
for n in (4, 5, 6, 19, 20, 21, 39, 40):
    print('n', n, 'K', (4 * n + 4) // 5, 'allowed', n // 20)
# n=19: one exclusion fails, n=20: one exclusion passes
for n0 in (19, 20):
    rows = perfect(0, n0) + rest + [(1, 0, .99, True)] * 0
    rows = [r for r in rows if r[0] != 1] + [(1, 1, .99, True)] * (n0 - 1) + [(1, 0, .99, True)]
    out = diagnose({'a': rows}, False)
    print('class 1 n=%d, one exclusion -> failed' % n0, out['shared']['a']['failed'], out['shared']['a']['excluded'])

# 2. Tie at the K-th candidate: cap equals tied value, all tied candidates count, a wrong leader at the same value too
rows = [(0, 0, .9, True)] * 2 + [(0, 0, .8, True)] * 3 + [(0, 6, .99, True)] * 0 + rest
rows += [(1, 0, .8, True)]  # truth 1, leader 0 at exactly the cap of class 0
caps, gaps = limits(rows, False)
print('tie: cap q0', caps[0], 'gaps', gaps, 'assess', assess(rows, caps, False)['correct'][0],
      assess(rows, caps, False)['excluded'][1])

# 3. Undetermined windows (leader 6) count in the denominator
rows = perfect(0, 16) + [(0, 6, .99, True)] * 4 + rest
print('16 correct + 4 abstain of 20 ->', diagnose({'a': rows}, False)['feasible'])
rows = perfect(0, 15) + [(0, 6, .99, True)] * 5 + rest
print('15 correct + 5 abstain of 20 ->', diagnose({'a': rows}, False)['feasible'],
      diagnose({'a': rows}, False)['per_profile']['a']['deficits'])

# 4. Outside the family: probability vectors where a class-weighted argmax passes but the leader rule cannot.
#    truth q3: 10 windows, leader q3 in 7 (p3=.6), in 3 windows p2=.50, p3=.45 (leader q2)
#    truth q2: 20 windows, leader q2 with p2=.9 (never confused with q3)
vecs = []
for _ in range(7):
    vecs.append((3, [.1, .0, .3, .6, .0, .0]))
for _ in range(3):
    vecs.append((3, [.05, .0, .5, .45, .0, .0]))
for _ in range(20):
    vecs.append((2, [.05, .0, .9, .05, .0, .0]))
for q in (0, 1, 4, 5):
    for _ in range(20):
        v = [0.] * 6
        v[q] = 1.
        vecs.append((q, v))
leader_rows = [(q, max(range(6), key=v.__getitem__), max(v), True) for q, v in vecs]
print('leader family:', diagnose({'a': leader_rows}, False)['feasible'],
      diagnose({'a': leader_rows}, False)['per_profile']['a']['deficits'])
w = [1, 1, 1, 1.2, 1, 1]
z = []
for q, v in vecs:
    s = [a * b for a, b in zip(v, w)]
    k = max(range(6), key=s.__getitem__)
    z.append((q, k))
for q in range(6):
    n = sum(1 for t, _ in z if t == q)
    ok = sum(1 for t, k in z if t == q == k)
    bad = sum(1 for t, k in z if t == q != k)
    print(' weighted argmax q%d: %d/%d correct, %d exclusions, pass=%s' % (q, ok, n, bad, 5 * ok >= 4 * n and 20 * bad <= n))
