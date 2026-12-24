"""Own check of the worked labelling example (LABEL_RULES.md, section 6.6). No Codex code imported."""
from bisect import bisect_left
CUT = 200
# (start_ms, phase) by acceptance time on the task scale; None = null
spans = [(0, 0), (310, 1), (400, 2), (760, 3), (1130, 4), (1450, None), (1720, 2), (2000, 0)]
windows = 13
end = windows * CUT
iv = [(s, (spans[i + 1][0] if i + 1 < len(spans) else end), q) for i, (s, q) in enumerate(spans)]
ends = [b for _, b, _ in iv]
labels = [iv[bisect_left(ends, i * CUT)][2] for i in range(1, windows + 1)]
known = sum(1 for (a, b, p), (c, d, q) in zip(iv, iv[1:]) if p is not None and q is not None)
print('labels', ['null' if q is None else 'q%d' % q for q in labels])
print('boundaries', len(iv) - 1, 'known changes', known)
