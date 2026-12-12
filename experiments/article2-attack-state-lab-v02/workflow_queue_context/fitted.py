"""Verify an externally witnessed original stdout archive from the released fitted stream."""
from hashlib import sha256
import math
from pathlib import Path

from workflow_queue_v2.operator_view import check, pair, probabilities
from workflow_queue_v2.stream import PERIOD_NS


PROFILE = 'W-Q4-L-passive-context/1'
VERSION = 'W-Q4-L-local-stream/1'
ARCHIVE_WITNESS = 'producer-attestation.json'
PINS = {
    'workflow_queue_admission_fit/frozen.json': '2f016e46e3476e82fdabfad8b0cc03243d8a68bf5baa74c61d08deefbc605250',
    'workflow_queue_admission_fit/test-registration.json': '84c506deafddad0f0e9616c5479262b1373b3d373b23aeb1aae488e9da43c29b',
    'workflow_queue_admission_fit/stream.py': 'f75079d3be9e17a8630c6da14cd916e23ae3baa07fe694cabce21cf7a8511c17',
    'workflow_queue_admission_fit/model.py': '9a95123029a1bcc33a81ebf9a6ef1326e57dee9173ecf62ab6b5d4cd068bd32a',
    'workflow_queue_admission/method.py': 'd8bed1e4b367af4405f0bb2927dbc7d3e49eeb104aa608ab51787dbc2d61f898',
    'workflow_queue_lineage/method.py': '01f212a2b25dfcda90168ac8e601f6c2db0a9ef9c9e170d5f0f92a8a44297b79',
    'workflow_queue_lineage/stream.py': '7202676e6eac75ae27bf9eb2ff77f230a59c8fbfc975a2b6f219f9e32c847e8f',
    'workflow_queue_v2/stream.py': 'b677723e9a07a4334d5f8399fc56742dbf43f3a3f6f78d8873c2c21e2d58d87b',
}
MODEL_SHA = PINS['workflow_queue_admission_fit/frozen.json']
TEST_SEAL_SHA = PINS['workflow_queue_admission_fit/test-registration.json']


def verify_binding(binding):
    check(type(binding) is list and len(binding)==5,'expected W-Q4-L stream binding')
    sid,epoch,boot,clock,origin=binding
    check(all(type(v) is str and v.strip() for v in (sid,epoch,boot)) and clock=='CLOCK_MONOTONIC'
          and type(origin) is int and origin>=0,'invalid W-Q4-L stream binding')


def read_decisions(raw,by_binding,roster,parse,fields,pinned):
    witness=parse(raw[ARCHIVE_WITNESS])
    fields(witness,'profile stream_version files_sha256 predictions_sha256 ready_bindings')
    check(witness['profile']=='W-Q4-L-stdout-attestation/1' and witness['stream_version']==VERSION
          and witness['files_sha256']==PINS and witness['predictions_sha256']==sha256(raw['predictions.jsonl']).hexdigest(),
          'unverified fitted stream release or captured stdout')
    root=Path(__file__).resolve().parents[1]
    for path,sha in PINS.items():
        pinned(root/path,sha)
    frozen=parse((root/'workflow_queue_admission_fit/frozen.json').read_bytes())
    heads=frozen['heads']
    unavailable={}
    for c,h in heads.items():
        z=h['intercept']+sum(w*(0-m)/s for w,m,s in zip(h['weights'],h['mean'],h['scale'],strict=True))
        z/=h['temperature']
        e=math.exp(-abs(z))
        unavailable[c]=1/(1+e) if z>=0 else e/(1+e)
    check(type(witness['ready_bindings']) is list,'expected witnessed ready bindings')
    attested=set()
    for binding in witness['ready_bindings']:
        verify_binding(binding)
        b=tuple(binding)
        check(b in by_binding and b not in attested,'unregistered or duplicate witnessed stream')
        attested.add(b)
    ready,closed=set(),set()
    decisions={}
    last_tick={}
    last_issue={}
    for line in raw['predictions.jsonl'].splitlines():
        row=parse(line)
        check(type(row) is dict,'invalid fitted stream record')
        verify_binding(row.get('binding'))
        b=tuple(row['binding'])
        check(b in attested and b not in closed,'foreign or closed fitted stream')
        kind=row.get('type')
        if kind=='ready':
            fields(row,'type version binding period_ns')
            check(b not in ready and row['version']==VERSION and row['period_ns']==PERIOD_NS,'invalid fitted stream ready')
            ready.add(b)
            last_tick[b]=b[-1]
            last_issue[b]=b[-1]
            continue
        check(b in ready,'fitted stream output before ready')
        if kind in ('stopped','receipt_status'):
            fields(row,'type binding status')
            if kind=='stopped':
                check(row['status']=='stopped','invalid fitted stream stop')
                closed.add(b)
            else:
                check(row['status'] in ('invalid_envelope','foreign_binding','before_enrollment',
                                        'late_or_invalid_ingress','invalid_census'),'invalid fitted stream status')
            continue
        fields(row,'type version binding tick_ns issued_ns point probability basis')
        check(kind=='decision' and row['version']==VERSION,'invalid fitted decision')
        t=row['tick_ns']
        key=by_binding[b]
        issued=row['issued_ns']
        check(type(t) is int and last_tick[b]<t<roster[key]['end_ns'] and (t-b[-1])%PERIOD_NS==0 and
              type(issued) is int and issued>=max(t,last_issue[b]),
              'out-of-order, duplicate or unregistered fitted tick')
        last_tick[b]=t
        last_issue[b]=issued
        pr,point,basis=row['probability'],row['point'],row['basis']
        check(probabilities(pr) and pair(point) and pair(basis) and basis['A']==basis['B'] and
              basis['A'] in ('observed_census','no_fresh_census'),'invalid fitted probability or basis')
        for c,h in heads.items():
            check(type(point[c]) is int and point[c]==int(pr[c]>=h['threshold']),'fitted point disagrees with threshold')
            if basis[c]=='no_fresh_census':
                check(math.isclose(pr[c],unavailable[c],abs_tol=1e-12,rel_tol=0),'incorrect score for absent census')
        decisions[key,t]={'point':point,'reason':basis['A']}
    check(ready==attested,'attested stdout missing ready records')
    return decisions
