"""Transfer the frozen 339 comparison to all four Qwen Parquet files."""
from hashlib import file_digest, sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PLAN = 'edd163260995660d9d2e06037f6698873db2726129b25c64874b3d4199d295fd'
RULE = '64497a9471ac46e68694567459d816238c8fdd8ca6418b6c7fd5fec531698d10'
MANIFEST = '82765682703f3d688c1359ad34ccd10621439a6ce0384549505abd3a74d61460'
TARGET = 'qwen36_27b_single_day'


def digest(path):
    return sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def check_code():
    if digest(HERE/'plane339.py') != RULE or digest(HERE/'PLAN339PLANE.md') != PLAN:
        raise ValueError('339 rule or plan changed')


check_code()
import plane339 as base


def inputs():
    check_code()
    base.require(digest(base.MANIFEST) == MANIFEST)
    spec = json.loads(base.MANIFEST.read_bytes())['files'][TARGET]
    paths, hashes = {}, {}
    for kind, expected in [('audit',1),('transcripts',3)]:
        base.require(len(spec[kind]) == expected)
        paths[kind], hashes[kind] = [], []
        for item in spec[kind]:
            path = (base.ROOT / item['path']).resolve(strict=True)
            base.require(path.is_relative_to(base.ROOT) and path.stat().st_size == item['bytes'])
            with path.open('rb') as src:
                fp = file_digest(src, 'sha256').hexdigest()
            base.require(fp == item['sha256'])
            paths[kind].append(path)
            hashes[kind].append(fp)
    return paths, hashes


def run():
    paths, hashes = inputs()
    calls = base.audit(paths['audit'])
    base.bind(paths['transcripts'], calls)
    result = base.compare([x for rows in calls.values() for x in rows])
    base.require((paths,hashes) == inputs())
    return dict(source=TARGET, sha256=hashes, rule=RULE, plan=PLAN, manifest=MANIFEST, **result)


if __name__ == '__main__':
    base.require(sys.argv[1:] in ([], ['--write']))
    text = json.dumps(run(), sort_keys=True, indent=2)+'\n'
    dest = HERE/'plane339b.json'
    if sys.argv[1:]:
        with dest.open('x',encoding='utf-8',newline='\n') as out:
            out.write(text)
    base.require(dest.read_text(encoding='utf-8') == text)
    print(text)
