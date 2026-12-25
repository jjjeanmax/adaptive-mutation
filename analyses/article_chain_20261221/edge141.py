"""Retrospective timing bounds. Preserve all original phase labels."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import score141b as labels
from score141b import HERE, check, digest, p, read, save, s


def audit(root):
    p.provenance(root)
    check(digest(HERE/'transitions141.json')==labels.PIN)
    outputs = p.unpack(read('transitions141')['tape'])
    matrix = defaultdict(Counter)
    edges = defaultdict(Counter)
    for i,r in enumerate(p.m.source(root)):
        refs = s.ref.reference(r)
        for ref,(_,candidate) in zip(refs,outputs[f'clean/both/{i}'],strict=True):
            at,due,actor,q,previous,edge,_,_,signature,returned = ref
            check(at<=due<=returned)
            for tag in ('all',f'q{q}'):
                c = matrix[tag]
                c['n'] += 1
                c['eligible'] += int(at<due)
                c['correct_with_slack'] += int(candidate==1<<q and at<due)
                c['at_edge'] += int(edge)
                c['excluded'] += int(not candidate & 1<<q)
                c['excluded_at_edge'] += int(edge and not candidate & 1<<q)
                c['same_return'] += int(at==returned)
            if edge and actor=='agent':
                c = edges[f'q{previous}_q{q}']
                c['n'] += 1
                c['same_return'] += int(at==returned)
                c['same_as_previous'] += int(candidate==1<<previous)
                c['same_as_current'] += int(candidate==1<<q)
                c[signature[2]] += 1
    return dict(trace=labels.PIN,by_phase=matrix,transitions=edges)


if __name__=='__main__':
    save('edge141',audit(Path(sys.argv[1])),sys.argv[2:])
