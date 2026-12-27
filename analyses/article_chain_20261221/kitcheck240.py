"""Run the isolated, unmodified offline kit on all ten conditional replay arms."""
from io import BytesIO
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import capture240 as cap
from capture240 import check, digest, pack, unpack, HERE
import package240 as pkg
import compare240c as comparison


def observe(cwd, raw, receipt, plan, frozen):
    cmd = [sys.executable,'-E','-S','-B','review240.py','observe','replay','0',
           plan,str(receipt)]
    result = subprocess.run(cmd,cwd=cwd,input=raw,capture_output=True,check=True)
    seal = receipt.read_bytes()
    check(result.stderr.strip().decode('ascii')==digest(seal))
    ticket = unpack(seal)
    check(ticket['profile']==pkg.r.profile() and ticket['plan']==plan and
          ticket['input']==digest(raw) and ticket['answers']==digest(result.stdout) and
          ticket['sessions']==12 and ticket['requests']==6088 and ticket['clock']=='replay'
          and ticket['uncertainty_ns']==0 and ticket['unused_markers']==0)
    replies = list(map(unpack,result.stdout.splitlines()))
    queries = [(x,q) for x in map(unpack,raw.splitlines()) if x['op']=='issue' for q in x['calls']]
    for ans,(group,q) in zip(replies,queries,strict=True):
        check(all(ans[k]==group[k] for k in ('session','at')))
        check(all(ans[k]==q[k] for k in ('token','method','service')))
        check(all(type(ans[k]) is int and 1<=ans[k]<=63 for k in ('main','fixed')))
        if ans['binding']!='source':
            check(all(ans[k] is None for k in ('task','version','attempt')))
    blob = cap.encode(replies)
    masks = bytes(x for j,x in enumerate(blob) if j%4<2)
    check(len(blob)==4*6088 and frozen==dict(rows=digest(blob),masks=digest(masks),
          claims=blob[2::4].count(1), conflict=blob[2::4].count(3)))
    return ticket


def audit(source, path):
    raw = path.read_bytes()
    files = pkg.bundle()
    pins = HERE/'forecasts240c.json'
    check(cap.a.c.digest(pins)==comparison.LOCK)
    saved = unpack(pins.read_bytes())
    plan = cap.a.c.digest(HERE/'PLAN240C.md')
    check(plan==saved['pins']['PLAN240C.md'])
    tickets = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        with ZipFile(BytesIO(raw)) as z:
            check(sorted(z.namelist())==sorted(files))
            for name,data in files.items():
                check(z.read(name)==data)
                target = root/name
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(data)
        cwd = root/HERE.relative_to(pkg.ROOT)
        for mode in cap.MODES:
            inputs = {arm:bytearray() for arm in cap.ARMS}
            for i,rec in enumerate(cap.f.m.source(source)):
                for block in cap.streams(rec,i,mode):
                    for arm,rows in block.items():
                        inputs[arm].extend(b''.join(map(pack,rows)))
            for arm,buf in inputs.items():
                tag = mode+'/'+arm
                tickets[tag] = observe(cwd,bytes(buf),root/str(len(tickets)),plan,
                                       saved['seals'][tag])
    check(tickets.keys()==saved['seals'].keys())
    return dict(bundle_equal=True,files=len(files),zip_sha256=digest(raw),profile=pkg.r.profile(),
                forecasts=comparison.LOCK, checker=cap.a.c.digest(Path(__file__)),
                tickets=tickets, decisions=sum(s['requests'] for s in tickets.values()),
                masks_and_bindings_equal=True,original_assignment=None,timely=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(cap.verify_or_write(HERE/'kitcheck240.json',
          audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
