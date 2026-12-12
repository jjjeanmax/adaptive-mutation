"""Register an independent TEST-only replication of the frozen FD2 guest workload.

Stage beside the original collect_fd.py / positions.py / protocol.json, as an ordinary
user on the intended Linux guest. Registration does not run a task or measure outcomes.
Only the prediction custodian should read replication-seed.json and roster.json.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import secrets
import subprocess
import sys
import time
import uuid


PARENT_SHA = '5aca20ba8c9ea94036c894e724a95a184f85f63087ecc296ade892d8d6012982'
PROFILE_PINS = {
    'protocol.json': 'a7a2b087a0a84ef10d082b6373be890bceb1fe6500d6f999f4c6e12a69a4b75f',
    'collect_fd.py': '93455a6cc166ae92386309cff9f90d9b11c6677bf9f58bee86360b39734de739',
    'positions.py': '95e28558a13bacc50777d7c75a40fdc0e4d6b9b029d4084c6712cc1967cab15f',
}
HERE = Path(__file__).resolve().parent
BOOT = Path('/proc/sys/kernel/random/boot_id')
OFFSETS = [i * 1_000_000 for i in range(15,316,15)]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def save(path, data):
    with path.open('x',encoding='utf-8',newline='\n') as stream:
        json.dump(data,stream,separators=(',',':'),allow_nan=False)
        stream.flush()
        os.fsync(stream.fileno())


def make_test(seed, prior_sids):
    groups, roster = [], {}
    for group in range(32,52):
        rng = random.Random(seed + group)
        cards = [(a,b,high) for a in range(2) for b in range(2) for high in range(2)]
        rng.shuffle(cards)
        sessions = []
        for a,b,high in cards:
            sid = uuid.uuid4().hex
            require(sid not in prior_sids and sid not in roster,'reused session')
            sessions.append({'sid':sid,'tick_offsets_ns':OFFSETS})
            card = {'high':high,'withhold_B_end':group % 8 == 7 and bool(a*b) and not high}
            for code,present in (('A',a),('B',b)):
                card[code] = {'present':bool(present),'start_ms':rng.randint(47,76),
                    'duration_ms':50 if (group+high+(code=='B'))%2==0 else 165,
                    'metadata_twin':bool(not present and group%4==0),
                    'postread_twin':bool(not present and group%4==2),
                    'extra_ms':rng.sample(range(21,287),3 if high else 1)}
            roster[sid] = card
        groups.append({'group':group,'split':'TEST','sessions':sessions})
    return groups, roster


def register(root, parent):
    require(root.is_absolute() and not root.exists(),'new absolute private data directory required')
    require(digest(parent)==PARENT_SHA,'unrecognized public parent registration')
    require(all(digest(HERE/name)==pin for name,pin in PROFILE_PINS.items()),'frozen FD2 profile changed')
    previous=json.loads(parent.read_bytes())
    prefix=[g for g in previous['groups'] if 0<=g['group']<32]
    require([g['group'] for g in prefix]==list(range(32)),'missing parent development groups')
    prior_sids={s['sid'] for g in previous['groups'] for s in g['sessions']}
    root.mkdir(mode=0o700)
    fixture=root/'fixture'
    fixture.mkdir()
    directory=fixture/'directory'
    directory.mkdir()
    for i in range(8):
        (directory/str(i)).write_text(str(i))
    (fixture/'blocks').write_bytes(bytes(range(128))*16)
    seed=secrets.randbits(256)
    require(seed!=974213,'prior seed reused')
    test,roster=make_test(seed,prior_sids)
    save(root/'replication-seed.json',{'seed':seed,'random':'CPython random.Random(seed+group)'})
    save(root/'roster.json',roster)
    reg={'profile':'W5-linux-process-fd-position-v2','run_id':str(uuid.uuid4()),
         'groups':prefix+test,'boot':BOOT.read_text().strip(),'clock':'CLOCK_MONOTONIC',
         'wall_registered_ns':time.time_ns(),'registered_ns':time.monotonic_ns(),
         'protocol_sha256':PROFILE_PINS['protocol.json'],'code_sha256':PROFILE_PINS,
         'roster_sha256':digest(root/'roster.json'),
         'replication':{'kind':'new_TEST_only','parent_registration_sha256':PARENT_SHA,
             'parent_run_id':previous['run_id'],'registration_program_sha256':digest(Path(__file__)),
             'seed_sha256':digest(root/'replication-seed.json'),'borrowed_parent_group_ids':list(range(32)),
             'fresh_test_group_ids':list(range(32,52)),
             'split_note':'0..31 are parent development references only. No replication training, calibration, policy fitting or development capture. New measurements and roster cover only groups 32..51.'}}
    save(root/'registration.json',reg)
    return {'registration_sha256':digest(root/'registration.json'),'run_id':reg['run_id'],
            'roster_sha256':reg['roster_sha256'],'seed_sha256':reg['replication']['seed_sha256']}


def collect(root, group, seal_sha256):
    """Run one preassigned TEST group only after operator supplies the independently fixed seal."""
    reg=json.loads((root/'registration.json').read_bytes())
    require(group in range(32,52) and reg['replication']['fresh_test_group_ids']==list(range(32,52)),
            'fresh TEST only')
    seal=root/'decision-seal.json'
    require(digest(seal)==seal_sha256 and len(seal_sha256)==64,'wrong approval seal')
    permit=json.loads(seal.read_bytes())
    require(permit['test_registration_sha256']==digest(root/'registration.json'),'different replication')
    require(all(len(permit[k])==64 and all(ch in '0123456789abcdef' for ch in permit[k])
                for k in ('policy_sha256','model_sha256','analysis_sha256')),'incomplete decision seal')
    require(digest(Path(__file__))==reg['replication']['registration_program_sha256'] and
            all(digest(HERE/n)==h for n,h in PROFILE_PINS.items()),'collector or registrar changed')
    require(not (root/f'g{group:03d}').exists(),'group already attempted; retain any failed capture')
    require(group==32 or (root/f'g{group-1:03d}'/'manifest.json').is_file(), 'previous TEST group incomplete')
    subprocess.run([sys.executable,'-B',str(HERE/'collect_fd.py'),'group',str(root),str(group)],check=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    cmd=parser.add_subparsers(dest='command',required=True)
    setup=cmd.add_parser('register')
    setup.add_argument('root',type=Path)
    setup.add_argument('parent_registration',type=Path)
    work=cmd.add_parser('group')
    work.add_argument('root',type=Path)
    work.add_argument('group',type=int)
    work.add_argument('--seal-sha256',required=True)
    args=parser.parse_args()
    os.umask(0o077)
    if args.command=='register':
        print(json.dumps(register(args.root,args.parent_registration)),flush=True)
    else:
        collect(args.root,args.group,args.seal_sha256)
