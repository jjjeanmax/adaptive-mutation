"""Replay both archives with every positive line length replaced by one."""
import sys

import prefix154 as base
from prepare135 import save, read, pack, digest, check, HERE
from trial150 import sha


def run(root, manifest):
    base.prefix150.verify(manifest)
    prior = read("prefix154")
    check(digest(HERE/"prefix154.json") == "d7b9d4315290b552fc7f3e8dc28a328cf378311958811255de969bfa6981b0e5")
    report = {}
    for kind in ("trial", "main"):
        rows = base.observations(root,kind)
        items = [e for row in rows for _,_,events in row['inputs'] for e in events]
        sizes = sorted({e['bytes'] for e in items})
        check(min(sizes)>1)
        original = iter([e['bytes'] for e in items])
        for e in items:
            e["bytes"] = 1
        answers = base.explain(rows)
        full = base.score(rows,answers)
        check(pack(full)==pack(prior['results'][kind]))
        # Compare actual codes per call, not only the aggregate reason table.
        for r in rows:
            for _,_,events in r['inputs']:
                for e in events:
                    e['bytes'] = next(original)
        check(answers==base.explain(rows))
        report[kind]=dict(rows=len(items),sizes=sizes,answers_sha256=full['answers_sha256'],
                          tasks=2*len(rows),trace_sha256=sha(pack(answers)))
        print(kind,report[kind],flush=True)
    return report


if __name__ == '__main__':
    save('scrub155',run(*sys.argv[1:3]),sys.argv[3:])
