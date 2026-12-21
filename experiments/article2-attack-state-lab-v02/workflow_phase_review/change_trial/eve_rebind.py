"""Second, single-use task confirmation with the original result preserved."""
from itertools import product
from random import Random
import sys
from . import eve_ownership as trial, run

PLAN = '5143efa03a1d00fc304ec58d3fa437491fbc3306'
MODES = (*trial.MODES,'both_missing','early','neighbor','duplicate_end')


def schedule():
    rng = Random(221202)
    for block in range(6):
        cases = list(product(MODES,('directory','file')))
        rng.shuffle(cases)
        for mode,resource in cases:
            yield mode,resource,block%2


def repeat(mode,lane,keys,owners,resource,uid,call,now,save,i,v):
    def finish(j):
        for _ in range(3):
            call(keys[j],'read')
    early = lane if mode in ('early','duplicate_end') else None
    if early is not None:
        finish(early)
    probes = [uid(),uid()]
    checks = [call(k,'inspect',nonce=probes[j]) for j,k in enumerate(keys)]
    for j in range(2):
        actual = None if mode=='both_missing' else checks[1-j if mode=='neighbor' else j]
        before = now()
        result = owners[j][1].recheck_owner(resource,probes[j],actual)
        wire = run.encode(result)
        issued = now()
        decoded = run.parse(wire)
        save('repeat',dict(index=i,lane=j,version=v,result=decoded,started_ns=before,
                           issued_ns=issued,returned_ns=now()))
    for j in range(2):
        if j != early:
            finish(j)


def execute(folder, internal):
    trial.execute(folder,internal,plan=schedule(),recovery=sys.modules[__name__])
