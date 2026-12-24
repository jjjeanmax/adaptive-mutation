"""Verify the frozen passive pipeline in a fresh interpreter, with LF text hashes."""
from pathlib import Path
import re
import sys
import group_check87 as group
from phase_replay.blind_windows import predictors

HERE,LAB = group.HERE,group.LAB
ROOT = HERE.parents[1]
P = LAB/'phase_replay'


def sha(path):
    return group.digest(path.read_bytes().replace(b'\r\n',b'\n'))


def snapshot(revision):
    group.require(re.fullmatch('[a-f0-9]{40}',revision))
    predictors()
    files = {Path(module.__file__).resolve() for module in list(sys.modules.values())
             if getattr(module,'__file__',None) and Path(module.__file__).resolve().is_relative_to(LAB)}
    files.update([HERE/'group_check87.py',Path(__file__).resolve(),HERE/'phase_shares81.json',
                  HERE/'PLAN84.md',P/'RANK_PLAN.md',LAB/'requirements-lock.txt'])
    weights = {}
    for model,pin in group.MODELS.items():
        folder = P/model
        selection = folder/'selection.json'
        group.require(sha(selection)==pin)
        weights[model] = group.parse(selection.read_bytes())['models'][model]
        group.require(sha(folder/(model+'.json'))==weights[model])
        files.update(folder.glob('*.json'))
    return dict(revision=revision,selection=group.MODELS,weights=weights,
                files={f.relative_to(ROOT).as_posix():sha(f) for f in files})


if __name__=='__main__':
    manifest = HERE/'manifest87.json'
    if len(sys.argv)==3 and sys.argv[1]=='--freeze':
        data = snapshot(sys.argv[2])
        with manifest.open('xb') as f:
            import json
            f.write((json.dumps(data,indent=2,sort_keys=True)+'\n').encode())
    data = group.parse(manifest.read_bytes())
    group.require(snapshot(data['revision'])==data)
    print(data['revision'],len(data['files']),sha(manifest))
