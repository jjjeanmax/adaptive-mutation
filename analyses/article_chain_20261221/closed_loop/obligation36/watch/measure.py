"""Isolated guest only. Watch the four brand-new job files, never system paths."""
import ctypes
import os
from pathlib import Path
import struct
import sys
import tempfile
from time import monotonic_ns as now
from hashlib import sha256

sys.path.insert(0,str(Path(__file__).resolve().parent))
import pair
from pair import enroll, channel, start, readback, proposer, get, send, check, message, rng
from watchdog import AGE, MODES, decide, usable, wire

MODIFY = 2
HEADER = struct.Struct('=iIII')
original_design = pair.design


def design():
    plan = original_design()
    for m in pair.CONDITIONS:
        modes = list(MODES)*25
        rng.shuffle(modes)
        for spec in plan:
            if spec[2] == m:
                spec.append(modes.pop())
        check(not modes)
    return plan


def arm(stack, files):
    libc = ctypes.CDLL(None, use_errno=True)
    listener = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    check(listener >= 0)
    stack.callback(os.close, listener)
    names = {}
    for c,fd in files.items():
        check(os.fstat(fd).st_size == 0)
        wd = libc.inotify_add_watch(listener, os.fsencode('/proc/self/fd/'+str(fd)), MODIFY)
        check(wd >= 0 and wd not in names)
        names[wd] = c
    return listener, names


def drain(listener, names):
    changed = []
    while True:
        try:
            raw = os.read(listener, 4096)
        except BlockingIOError:
            return changed
        check(len(raw) > 0)
        for wd,mask,cookie,length in HEADER.iter_unpack(raw):
            check(wd in names and mask == MODIFY and cookie == length == 0)
            changed.append(names[wd])


def submit(stack,desk,service,spec,session,tasks,version):
    jobs = enroll(spec,session,tasks,version)
    mode = spec[2]
    begin = now()
    send(desk,[[r['key'],r['cells'][r['anchor']],begin+AGE] for r in jobs])
    grants = get(desk)
    observed = now()
    rows = []
    files = {}
    for job,doc in zip(jobs,grants):
        cells = job['cells']
        for c in cells:
            files[c] = stack.enter_context(tempfile.TemporaryFile(dir='.')).fileno()
        job['offered'] = {}
        registered = cells[::-1] if mode=='common' else cells
        rows.append(dict(key=job['key'],order=dict(doc,received=observed),
                         roster=dict(zip(job['agents'],registered)),offers=[]))
    reader,peer = channel(stack)
    start(stack,readback,peer,files)
    peer.close()
    inbox,bus = channel(stack,True)
    owners,links = {},{}
    participants = [(i,j) for i in range(2) for j in range(2)]
    rng.shuffle(participants)
    for i,j in participants:
        job = jobs[i]
        link,peer = channel(stack)
        pid = start(stack,proposer,peer,bus,files[job['cells'][j]])
        peer.close()
        owners[pid] = i,j
        links[i,j] = link
    for i,j in rng.sample(participants,4):
        job = jobs[i]
        claimed = job['cells'][j^(mode in ('wrong','common'))]
        send(links[i,j],[job['key'],job['op'],claimed])
    entries = []
    for _ in participants:
        pid,(key,ticket,op) = message(inbox)
        seen = now()
        i,j = owners[pid]
        job = jobs[i]
        sender = job['agents'][j]
        check(key==job['key'] and sender not in job['offered'])
        job['offered'][sender] = ticket
        entries.append([ticket,key[3],op,sender])
        rows[i]['offers'].append(dict(key=key,ticket=ticket,sender=sender,seen=seen))
    send(service,entries)
    check(get(service)=='ready')
    send(service,[[r['key'],r['offered'][r['agents'][r['selected']]]] for r in jobs])
    replies = get(service)
    seen = now()
    for r,event in zip(rows,replies):
        check(event['key']==r['key'])
        r['service'] = dict(event,seen=seen)

    def settle(stage):
        for i,j in rng.sample(participants,4):
            s = rows[i]['service']
            item = [s['key'][3],s['ticket'],s['work']['product']]
            send(links[i,j],item if jobs[i][stage]==j else None)
        reports = {}
        for _ in jobs:
            pid,event = message(inbox)
            stamp = now()
            i,j = owners[pid]
            check(i not in reports and event['key']==jobs[i]['key'])
            reports[i] = dict(event,sender=jobs[i]['agents'][j],seen=stamp)
        return [reports[i] for i in range(2)]

    # Each temporary file is new. Arm after redemption and before releasing the writes.
    listener, names = arm(stack, files)
    armed = now()
    reports = settle('initial')
    original = drain(listener, names)
    scenario = spec[3]
    if scenario in ('noise', 'collision'):
        for job, row in zip(jobs, rows):
            s = row['service']
            width = len(wire([job['key'][3],s['ticket'],s['work']['product']]))
            sibling = job['cells'][job['initial'] ^ 1]
            os.ftruncate(files[sibling], width if scenario == 'collision' else 1)
    additional = drain(listener, names)
    public = ([] if scenario in ('loss','collision') else original) + additional
    for row in rows:
        wanted = set(row['roster'].values())
        row['witness'] = dict(key=row['key'], ticket=row['service']['ticket'], armed=armed,
                              changed=[c for c in public if c in wanted],
                              sizes={c:os.fstat(files[c]).st_size for c in wanted}, seen=now())
    for row,event in zip(rows,reports):
        row['use'] = None if mode=='missing' else event
    send(pair.observer,[rows,begin])
    packet = get(pair.observer)
    received = now()
    checked = now()
    answers = [usable(dict(key=r['key'],tick=packet['tick'],issued=packet['issued'],answers=a),
                      row['key'],begin,checked)
               for r,row,a in zip(packet['bindings'],rows,packet['answers'])]
    applied = now()
    receipt = dict(received=received,checked=checked,applied=applied,answers=answers,
                   sha=sha256(wire(packet)).hexdigest())
    final = settle('final')
    send(reader,'finish')
    written = get(reader)
    return dict(rows=rows,begin=begin,**packet),dict(jobs=jobs,reports=reports,final=final,first=original,extra=additional),receipt,written


if __name__ == '__main__':
    check(sys.argv[1:] in (['full'],['smoke']))
    pair.submit = submit
    pair.design = design
    pair.decide = decide
    pair.main(sys.argv[1] == 'smoke')
