"""Paired passive checks on both sides of the last snapshot."""
from itertools import product
from random import Random
import sys
from . import eve_ownership as trial, run

PLAN = '079749b14feef8ed955ff9384349de11f291422f'
MODES = ('before','after')


def schedule():
    rng = Random(221203)
    for _ in range(6):
        cases = list(product(MODES,('directory','file'),(0,1),(0,1)))
        rng.shuffle(cases)
        yield from cases


def repeat(mode,lane,keys,owners,resource,uid,call,now,save,i,v,*,tokens,cutoff):
    def finish(j):
        for _ in range(3):
            call(keys[j],'read')
    if mode=='before':
        finish(lane)
    probes = [uid(),uid()]
    checks = [call(k,'inspect',nonce=probes[j]) for j,k in enumerate(keys)]
    if mode=='after':
        finish(lane)
    for j,k in enumerate(keys):
        before = now()
        result = owners[j][1].recheck_owner(resource,probes[j],checks[j])
        wire = run.encode(result)
        issued = now()
        decoded = run.parse(wire)
        req = dict(expected_token=tokens[j],expected_version=v,expected_resource=resource,
                   eligible=decoded['status']=='current' and issued<cutoff,digest=decoded['decision_sha256'])
        use = call(k,'use',**req)
        receipt = run.parse(run.encode(use['reply']))
        save('repeat',dict(index=i,lane=j,version=v,result=decoded,started_ns=before,
                           issued_ns=issued,admitted=receipt['admitted'],returned_ns=now()))
    finish(1-lane)


def execute(folder, internal):
    trial.execute(folder,internal,plan=schedule(),recovery=sys.modules[__name__])
