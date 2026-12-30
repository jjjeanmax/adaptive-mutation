"""One-thread independent verification of every compiled state against 344."""
from collections import Counter, deque
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import live349 as t
from live349 import engine as a, verify

OUT = HERE/'automaton349.json'


def audit():
    # BFS reconstructs shortest input for every prefix state directly from
    # the dense table. Check failure links independently by literal suffixes.
    model = a.Compiled(*t.inputs())
    words, queue = {b'':0}, deque([b''])
    seen = {0}
    alphabet = (0, *range(2, 2+2*len(a.m.OPS)))
    while queue:
        path = queue.popleft()
        for bit in alphabet:
            child = model.step[words[path]][bit]
            if child not in seen:
                new = path + bytes([bit])
                seen.add(child)
                queue.append(new)
                words[new] = child
    verify(len(words) == len(model.step))
    totals = Counter(states=len(words))
    for path, state in words.items():
        verify(len(path)<=a.m.DEPTH and 0 not in path[1:])
        for symbol in alphabet:
            extended = path + bytes([symbol])
            winner = next(words[extended[i:]] for i in range(len(extended)+1)
                          if extended[i:] in words)
            verify(winner == model.step[state][symbol])
            totals['edges'] += 1
        context = tuple(1<<v for v in reversed(path))
        for k, group in enumerate([1<<i for i in range(8)] + [a.m.GET, a.m.POST]):
            direct = model.base._projection(group, context)
            verify(direct == model.output[state][k])
            totals['responses'] += 1
            totals['single'] += direct.bit_count()==1
    return totals


if __name__ == '__main__':
    verify(sys.argv[1:] in ([],['--write']))
    raw = (json.dumps(audit(),sort_keys=True,indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    verify(raw==OUT.read_bytes())
    print(sha256(raw).hexdigest())
