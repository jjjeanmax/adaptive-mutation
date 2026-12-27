"""Replay each r08b run with a fresh, locally extracted holder. No labels or markers.

From this directory run python -B kitcheck239.py PATH_TO_R08B PATH_TO_ZIP.
Only projection and comparison run here. Each observer receives JSONL via stdin
and writes predictions to a pipe. The plan pin identifies PLAN239.md for this
replay check only. No independent truth, application or timing review is made.
"""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch
from zipfile import ZipFile

import package239
import verify239 as v
from review239 import digest, pack, require, unpack

DEST = v.HERE/'kitcheck239.json'


def extract(raw, root):
    files = package239.bundle()
    with ZipFile(BytesIO(raw)) as z:
        require(sorted(z.namelist()) == sorted(files))
        for item in z.infolist():
            require(item.file_size == len(files[item.filename]))
            require(z.read(item) == files[item.filename])
        z.extractall(root)
    require({p.relative_to(root).as_posix():p.read_bytes()
             for p in root.rglob('*') if p.is_file()} == files)
    return len(files), files['PROFILE.txt'].decode('ascii').strip()


def project(rec, i, mode):
    """Tap only the two observation messages sent by the marker-free adapter."""
    feed = v.live.Session.feed
    stream = bytearray()

    def capture(reader, event):
        require(event['op'] in ('issue','close'))
        require(event['session'] == f's{i}')
        if event['op']=='close':
            require(all(r['task'] is r['version'] is r['attempt'] is None
                        for r in event['results']))
        stream.extend(pack(event))
        return feed(reader,event)

    with patch.object(v.live.Session,'feed',capture):
        expected = v.replay(rec,i,mode)
    return bytes(stream),expected


def observe(cwd, source, expected, profile, plan, i, mode):
    ticket = cwd/f'{mode}-{i}.json'
    cmd = [sys.executable,'-E','-S','-B','review239.py','observe','replay','0',plan,ticket.name]
    job = subprocess.run(cmd,cwd=cwd,input=source,capture_output=True,check=True)
    seal = ticket.read_bytes()
    require(job.stderr.strip().decode('ascii') == digest(seal))
    ticket.unlink()
    forecasts = job.stdout.splitlines()
    n = len(forecasts)
    require(n and unpack(seal) == dict(profile=profile,clock='replay',uncertainty_ns=0,
            plan=plan,input=digest(source),answers=digest(job.stdout),sessions=1,requests=n,
            gaps=0,conflicts=0,ends=0,unused_markers=0))
    masks = bytearray()
    outputs = iter(forecasts)
    lines = source.splitlines()
    require(len(lines) == 2*len(expected))
    for raw,(at,pairs) in zip(lines[::2],expected,strict=True):
        group = unpack(raw)
        require(group['op']=='issue' and group['at']==at)
        for q,pair in zip(group['calls'],pairs,strict=True):
            answer = unpack(next(outputs))
            require(answer == dict(session=f's{i}',at=at,token=q['token'],method=q['method'],
                    service=q['service'],binding='absent',task=None,version=None,attempt=None,
                    main=pair[0],fixed=pair[1]))
            for k in ('main','fixed'):
                require(type(answer[k]) is int and 1 <= answer[k] <= 63)
                masks.append(answer[k])
    require(len(masks)==2*n and next(outputs,None) is None)
    return masks,n


def audit(source, zip_path):
    saved = json.loads(v.DEST.read_bytes())
    plan = v.a.c.digest(v.HERE/'PLAN239.md')
    require(plan == saved['pins']['PLAN239.md'])
    raw = zip_path.read_bytes()
    totals = Counter()
    seals = {mode:sha256() for mode in v.MODES}
    counts = {mode:[] for mode in v.MODES}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        files,profile = extract(raw,root)
        cwd = root/v.HERE.relative_to(package239.ROOT)
        for i,record in enumerate(v.f.m.source(source)):
            rec = v.observations(record)
            for mode in v.MODES:
                stream,expected = project(rec,i,mode)
                masks,n = observe(cwd,stream,expected,profile,plan,i,mode)
                require(sum(x.get('n',0) for x in saved['runs'][mode][i]['phases']) == n)
                seals[mode].update(masks)
                counts[mode].append(n)
                totals.update(groups=len(expected),absent=n,processes=1)
    actual = {k:s.hexdigest() for k,s in seals.items()}
    require(actual == saved['mask_digests'])
    require(totals == dict(processes=24,groups=10240,absent=12176))
    require(all(len(ns)==12 and sum(ns)==6088 for ns in counts.values()))
    return dict(bundle_equal=True,files=files,zip_sha256=digest(raw),profile=profile,
                plan=plan,verify239=v.a.c.digest(v.DEST),checker=v.a.c.digest(Path(__file__)),
                clock='replay',uncertainty_ns=0,counts=counts,totals=totals,claimed_bindings=0,
                mask_digests=actual,masks_equal=True,independent_bindings=None,timely=None)


if __name__ == '__main__':
    require(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(v.verify_or_write(DEST, audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
