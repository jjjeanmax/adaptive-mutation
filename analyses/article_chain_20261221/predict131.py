"""Only the expected operation list and operation prefix reach OrderHistory.

Use the task-disjoint release. This is ordinal replay. The publisher's
trajectory groups provide the association; they do not prove receipt times.
"""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0,str(LAB))
from phase_order_match import OrderHistory, Order, Request

REV = '014a514fa998b4ac4519579fceb8a5884b379bda'
PINS = {
    "banking_tasks.json": "48b8199fce153f763f3f9b4a1d999a4d0bf6ec22f06e91fe6bd4eb39f0ccab23",
    "coding_tasks.json": "3eebb563bcd46d6f07028dca762af8edbbb00312a3e1133eb18da4f99b46b668",
    "email_tasks.json": "89a77f10bc014bbb14bcdfa3908476e6612ab4e20ca354cba0bf1356b7471675",
    "medical_tasks.json": "20760cdef2dffad94082c3ea7d1c0782f318ffd0763e8baed5a7b3521b2dfd6b",
    "test.jsonl": "df1c15dd6f25f52d66d2cd19852326b78fd8d6dbf9f6f2c71da913761132a6c9",
    "train.jsonl": "74ebd2a081a97e4a986b2456e33b1840e954f5e945c184825ef0b87a07715435",
    "val.jsonl": "50fcc3b3b2f03843b1289ba6518a1f2789c3ca4e6a1dc4687869f5e980c43c14",
    "web_tasks.json": "09e13e6f5b1e7999d07619b3ce233a4c0ca25833c46cba3cd288f22ec485b9fb"
}
PARTS = ('train','val','test')
COUNTS = ((180,9081,51507),(35,1733,9721),(35,1722,9796))
METHODS = ('outside','excess','ever','none')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def raw(folder,name):
    buf = (folder/name).read_bytes()
    check(sha256(buf).hexdigest()==PINS[name],'source bytes changed')
    return buf


def archive(folder, split):
    for line in raw(folder,split+'.jsonl').splitlines():
        yield json.loads(line)


def templates(folder):
    expected = {}
    for name in sorted(PINS):
        if not name.endswith('_tasks.json'):
            continue
        for item in json.loads(raw(folder,name)):
            key = item['agent_type'],item['instruction']
            check(key not in expected,'ambiguous template')
            expected[key] = tuple(item['expected_tools'])
    check(len(expected)==250,'template coverage')
    return expected


def estimates(index,expected,operations):
    # Local counters for replay, never presented as independent records.
    session = str(index)
    history = OrderHistory(session,'job',1,expected)
    for i,op in enumerate(operations,1):
        call = str(i)
        order = Order(session,'job',1,i,call)
        req = Request(session,'job',1,call,i,i)
        value = history.step(order,req,op,complete=True)
        check(None not in value,'lost binding')
        yield (*value,False)


def predict(folder):
    pool = templates(folder)
    seen,ids = set(),set()
    output, audit = {},{}
    for split, totals in zip(PARTS,COUNTS,strict=True):
        tasks, traces = set(),[]
        digest, events = sha256(),0
        for i,item in enumerate(archive(folder,split)):
            check(item['split']==split and item['id'] not in ids,'duplicate or wrong split')
            ids.add(item['id'])
            key = item['agent'],item['task']
            check(key in pool and key not in seen,'template leakage')
            tasks.add(key)
            ops = tuple(step['tool'] for step in item['steps'])
            check(ops,'empty trajectory')
            decisions = tuple(estimates(i,pool[key],ops))
            digest.update(json.dumps([i,decisions],separators=(',',':')).encode('ascii')+b'\n')
            events += len(ops)
            traces.append((key,ops,decisions))
        check((len(tasks),len(traces),events)==totals,'release drift')
        seen.update(tasks)
        audit[split] = dict(templates=len(tasks),trajectories=len(traces),
                            operations=events,decisions_sha256=digest.hexdigest())
        output[split] = traces
    return dict(revision=REV,methods=list(METHODS),counts=audit,pins=PINS),output,pool


def guard(name,result,write=False):
    p = HERE/name
    if write:
        with p.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True,allow_nan=False)
            f.write('\n')
    else:
        check(result==json.loads(p.read_bytes()),'record mismatch')


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']),'expected directory [--write]')
    result,_,_ = predict(Path(sys.argv[1]))
    guard('frozen131.json',result,len(sys.argv)==3)
    print(result['counts'])
