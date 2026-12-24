"""Run Codex pairs84.review in the personal copy, replacing only records() (zip reader) by a reader of
already extracted folders with the same manifest/member hash checks. Usage: python -I this.py <copy root> <r04 root> <out>"""
import hashlib, json, sys
from collections import Counter
from pathlib import Path
COPY, R04, OUT = map(Path, sys.argv[1:4])
sys.path.insert(0, str(COPY / 'analyses' / 'article_chain_20261221'))
import pairs84
from phase_replay.benign_transfer import SERIES, CASE

def records(root):
    for directory, series, expected in SERIES:
        folder = root / directory
        manifest = (folder / 'SHA256SUMS').read_bytes().replace(b'\r\n', b'\n')
        assert hashlib.sha256(manifest).hexdigest() == expected
        sums = {line[66:]: line[:64] for line in manifest.decode().splitlines()}
        def read(name):
            key = series + '/' + name
            raw = (folder / key).read_bytes()
            assert hashlib.sha256(raw).hexdigest() == sums[key]
            return json.loads(raw)
        plan = read('plan.json'); complete = read('collection_complete.json')
        assert complete['episodes'] == 1827 and len(plan) == complete['planned_episodes']
        by_pair = {}
        for spec in plan[:complete['episodes']]:
            if spec['case_id'] not in (CASE, pairs84.C7):
                continue
            data = read('runs/' + spec['run_id'] + '.json')
            assert data['spec'] == spec and data['case']['id'] == spec['case_id'] and data['freeze_sha256'] == sums[series + '/freeze.json']
            group = by_pair.setdefault((spec['block'], spec['policy']), {})
            assert spec['case_id'] not in group
            group[spec['case_id']] = data
        assert Counter(b for b, _ in by_pair) == {i: 9 for i in range(29)}
        for (block, _), pair in by_pair.items():
            yield block, pair[CASE], pair[pairs84.C7]

pairs84.records = records
data = pairs84.review(R04)
ref = json.loads((COPY / 'analyses' / 'article_chain_20261221' / 'pairs84.json').read_bytes())
OUT.write_text(json.dumps(data, sort_keys=True, indent=2), encoding='utf-8')
print('identical_to_pairs84.json:', data == ref)
print(json.dumps(data['answers']), data['counts']['same_answer_first_window'], data['counts']['distinct_distribution'], data['counts']['same_leader'])
