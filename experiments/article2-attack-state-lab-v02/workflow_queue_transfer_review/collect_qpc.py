"""Second pre-registered transfer. Use cross-process Windows QPC for every event."""
from argparse import ArgumentParser
import ctypes
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import sys
import tempfile
import time
import uuid

from . import collect
from .design import SEED


ORIGINAL_CALLER = collect.caller
ORIGINAL_RECEIVER = collect.receiver


def attest(role):
    info=time.get_clock_info('perf_counter')
    if 'QueryPerformanceCounter' not in info.implementation or info.resolution>1e-6:
        raise ValueError('unexpected process clock')
    # SYSTEM_BOOT_ENVIRONMENT_INFORMATION starts with the boot environment GUID.
    buffer=ctypes.create_string_buffer(64)
    needed=ctypes.c_ulong()
    status=ctypes.windll.ntdll.NtQuerySystemInformation(90,buffer,len(buffer),ctypes.byref(needed))
    if status!=0 or needed.value<16:
        raise ValueError('cannot identify Windows boot clock domain')
    boot_digest=hashlib.sha256(uuid.UUID(bytes_le=buffer.raw[:16]).bytes).hexdigest()
    label={'role':role,'implementation':info.implementation,'nominal_resolution_s':info.resolution,
           'boot_domain_sha256':boot_digest,'sample_ns':time.perf_counter_ns()}
    folder=Path(os.environ['LAB02_QPC_TRANSFER_DIRECTORY'])
    with (folder/f'{role}.json').open('x') as out:
        json.dump(label,out)


def caller_qpc(lanes, admin, group):
    attest('caller')
    collect.clock = time.perf_counter_ns
    ORIGINAL_CALLER(lanes, admin, group)


def receiver_qpc(incoming, result):
    attest('receiver')
    collect.clock = time.perf_counter_ns
    ORIGINAL_RECEIVER(incoming, result)


def main(folder):
    clockinfo = time.get_clock_info('perf_counter')
    if platform.system()!='Windows' or 'QueryPerformanceCounter' not in clockinfo.implementation or clockinfo.resolution>1e-6:
        raise ValueError('high-resolution Windows QPC clock is required')
    reg_bytes=(collect.HERE/'qpc-capture-registration.json').read_bytes()
    reg=json.loads(reg_bytes)
    for file,h in reg['files'].items():
        if hashlib.sha256((collect.LAB/file).read_bytes()).hexdigest()!=h:
            raise ValueError('registered input changed: '+file)
    frozen=json.loads((collect.LAB/'workflow_queue_admission_fit/frozen.json').read_bytes())
    collect.clock=time.perf_counter_ns
    collect.caller=caller_qpc
    collect.receiver=receiver_qpc
    folder.mkdir()
    order=list(range(96))
    random.Random(SEED+1).shuffle(order)
    for i in order:
        started=time.time_ns()
        with tempfile.TemporaryDirectory() as work:
            os.environ['LAB02_QPC_TRANSFER_DIRECTORY']=work
            attest('service')
            data=collect.group_capture(i,Path(work),frozen)
            clocks=[json.loads((Path(work)/f'{role}.json').read_bytes()) for role in ('service','caller','receiver')]
            if len({(c['boot_domain_sha256'],c['implementation'],c['nominal_resolution_s']) for c in clocks})!=1:
                raise ValueError('the three actors do not share the same tested clock')
        data.update(registered_sha256=hashlib.sha256(reg_bytes).hexdigest(),
                    utc_bracket_ns=[started,time.time_ns()], os=platform.platform(), python=sys.version.split()[0],
                    timing={'implementation':clockinfo.implementation,'nominal_resolution_s':clockinfo.resolution,
                            'clock_attestations':clocks})
        with gzip.open(folder/f'g{i:02d}.json.gz','xb',compresslevel=5) as f:
            f.write(json.dumps(data,separators=(',',':'),allow_nan=False).encode())
        print(i,flush=True)


if __name__=='__main__':
    parser=ArgumentParser(description=__doc__)
    parser.add_argument('folder',type=Path)
    main(parser.parse_args().folder)
