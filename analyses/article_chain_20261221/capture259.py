"""One incoming observation at a time. No labels or time-of-use at issue."""
from base64 import b64encode, b64decode
from collections import defaultdict
from copy import copy
from pathlib import Path
import json
import sys
import zlib

import capture257c as prior
import score257c as sealed
from capture257c import HERE, a, MODES, prefix as p, check, verify_or_write
from phase_request_arrival import Arrival, Call, Result, Seen

DEST = HERE/'forecasts259.json'
ARMS = ('current','safe','plain')


def pins():
    check(a.c.digest(prior.DEST)==sealed.LOCK)
    paths = (Path(__file__),HERE/'PLAN259.md',prior.DEST,Path(prior.__file__),
             a.LAB/'phase_request_arrival.py',a.LAB/'phase_request_direct.py',
             a.LAB/'phase_request_worker_history.py',p.f.MODEL,p.DEST)
    prior.pins()
    return {f.name:a.c.digest(f) for f in paths}


def inputs(rec, i, mode):
    """Release earlier confirmations first. Do not iterate past the current event."""
    hidden = iter(p.f.m.losses(sys.maxsize, mode.removeprefix('both_'), i))
    clients = iter(rec['clients'])
    changes = iter(rec['mutations'])
    client = next(clients,None)
    mutation = next(changes,None)
    previous = -1
    sites = {}
    notice = old = None
    secondary, downstream = defaultdict(list), defaultdict(list)
    for e in rec['events']:
        at = p.stamp(e)
        if e['source'] in ('auth','flow'):
            secondary[p.support.identity(e)].append(e)
        elif e['source']=='http' and e['target']=='peer':
            downstream[e['request_id']].append(e)
        if not p.direct(e):
            continue
        check(at>=previous)
        missing = next(hidden)
        site = sites.setdefault(e['target'],len(sites))
        call = Call(e['request_id'],e['server_session_before_id'],e['method'],site,
                    0 if missing else p.handler(e['method'],e['path']))
        confirmations = []
        first_notice = None
        if at>previous:
            while client and p.ns(client['time_s'])<at:
                info = client['actual_response_binding']
                confirmations.append(Seen(info['request_id'],info['server_session_id'],
                                          p.ns(client['time_s'])))
                client = next(clients,None)
            if mutation and p.stamp(mutation)<at:
                first_notice = notice = (p.ns(mutation['completed_s']),p.stamp(mutation))
                old = mutation['from']
                mutation = None
        change = p.Change(sites[old],*notice) if notice and old in sites else None
        # The coroutine resumes here only after the estimate is issued.
        yield at,call,tuple(confirmations),first_notice,change
        identity = p.support.identity(e)
        messages = secondary.pop(identity,[])
        current = [e,*messages]
        for message in messages:
            if message['source']=='flow':
                current.extend(downstream.pop(message['downstream_request_id'],[]))
        (uid,source,value), = p.support.support(current)
        check(identity==uid)
        result = Result(call.token,e['server_session_after_id'],None if missing else e['status'],
                        source=='flow' and bool(value))
        yield result,value if source=='auth' else None
        previous = at


def clone(reference):
    # The grouped control uses the old public issue method. Branch before
    # closing the group. Inference has no side effects on the saved trails.
    tracker,kept = reference.arms[0]
    x = copy(tracker)
    for name in ('live','seen','retired','series','interrupted','last','past','transfer'):
        setattr(x,name,copy(getattr(tracker,name)))
    branch = p.Observer.__new__(p.Observer)
    branch.pending = False
    other = copy(x)
    for name in ('live','seen','retired','series','interrupted','last','past','transfer'):
        setattr(other,name,copy(getattr(tracker,name)))
    branch.arms = [(x,kept),(other,kept)]
    return branch


def replay(rec,i,mode,model,verification):
    observer = Arrival(model)
    reference = p.Observer(model)
    linked = prior.live.Receiver(verification)
    state,receipts,local = {},{},{}
    stream = inputs(rec,i,mode)
    last = -1
    group = []
    results = []
    for at,call,earlier,note,change in stream:
        if at!=last:
            if group:
                reference.issue(last,tuple(group),seen,alert,visible)
                reference.close(last,tuple(group),tuple(results),names,bits)
            group,results,bits = [],[],{}
            seen,alert = earlier,note
        visible = change
        names = state
        state[call.service] = call.service
        mask = observer.begin(at,call,earlier,notice=note,change=change,proof=local.get(call.before))
        check(not observer.broken)
        group.append(call)
        # Independent 238 truncation followed by the old ordered receiver.
        controls,_ = clone(reference).issue(at,tuple(group),seen,alert,change)
        base = controls[0][-1][0]
        r = prior.live.Request(*call)
        proof = receipts.get(call.before)
        ticket = linked.begin(at,r,proof=proof)
        check(linked.accept(ticket))
        ctrl = prior.choose(linked,ticket,base,proof)
        check(mask.plain==base and mask.current==ctrl.receipt)
        yield (*mask,len(group))
        result,witness = next(stream)
        results.append(result)
        if witness is not None:
            bits[call.token,call.before,result.after,call.service] = witness
        got = observer.close(result,witness)
        old = linked.close(ticket,prior.live.Finish(call.token,result.after,result.status))
        check(not observer.broken and not linked.broken)
        if call.before!=result.after:
            local.pop(call.before,None)
            receipts.pop(call.before,None)
            local[result.after],receipts[result.after] = got,old
        last = at
    check(observer.pending is None and not observer.broken)


def unpack(entry):
    encoded,n,digest = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    check(a.pin(data)==digest and len(data)==4*n)
    rows = list(zip(*[iter(data)]*4,strict=True))
    for current,safe,plain,k in rows:
        check(1<=current<=63 and 1<=plain<=63 and 1<=safe<=63 and k>0)
        check(current&safe==current and (plain==63 or plain==current))
    return rows


def capture(root):
    meta = pins()
    tree = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    verification = prior.live.cap.estimator()
    records = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        for mode in MODES:
            rows = list(replay(rec,i,mode,tree,verification))
            data = bytes(x for row in rows for x in row)
            record = [b64encode(zlib.compress(data,9)).decode('ascii'),len(rows),a.pin(data)]
            check(rows==unpack(record))
            records[f'{i}/{mode}'] = record
    check(len(records)==24 and pins()==meta)
    return dict(pins=meta,arms=list(ARMS),records=records,delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
