"""Audit only the selection manifest of the benign controls. No traces or task bodies."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from urllib.request import urlopen


URL = 'https://huggingface.co/datasets/palaestraresearch/monitoringbench-honest-550/resolve/399904708b31807c7cb13333e78f90cf8359a63e/manifest.jsonl'
SHA = '817dc2afc86c53a2a7753695d8f8086b8117c90c1daffafd6c56fad63c781874'


def audit(raw):
    if sha256(raw).hexdigest()!=SHA:
        raise ValueError('unexpected selection manifest')
    rows = [json.loads(line) for line in raw.splitlines()]
    tasks = Counter(r['task_id'] for r in rows)
    files = defaultdict(set)
    per_file = defaultdict(set)
    for r in rows:
        t = r['task_id']
        if t!=r['source_sample_id']:
            raise ValueError('inconsistent identifier')
        files[t].add(r['source_sha256'])
        per_file[r['source_sha256']].add(t)
    # Transitive closure keeps a task even when it spans several source logs.
    remaining = set(tasks)
    groups = []
    while remaining:
        group = {min(remaining)}
        while True:
            expanded = {s for t in group for f in files[t] for s in per_file[f]}
            if group==expanded:
                break
            group = expanded
        remaining -= group
        groups.append(sum(tasks[t] for t in group))
    return dict(records=len(rows),ids=len({r['source_sample_uuid'] for r in rows}),
                files=len(per_file),tasks=len(tasks),singletons=sum(n==1 for n in tasks.values()),
                repeated_rows=sum(n for n in tasks.values() if n>1),
                cross_file_tasks=sum(len(f)>1 for f in files.values()),
                cross_file_rows=sum(tasks[t] for t,f in files.items() if len(f)>1),
                components=len(groups),largest=max(groups))


if __name__ == '__main__':
    with urlopen(URL,timeout=20) as response:
        result = audit(response.read(256*1024))
    print(json.dumps(result,indent=2))
