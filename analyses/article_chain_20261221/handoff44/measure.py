"""Local lifecycle check. All command observations use artificial software fixtures."""
import io
import json
from pathlib import Path
import random
import subprocess
import sys
import time
from types import SimpleNamespace

from lease import SingleUse

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[2] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from workflow_phase_review import task_handoff as hand, test_task_command as cmd
from workflow_phase_review import test_task_handoff as data


UNIT = 10_000_000
LIMIT = 250_000_000
NOW = time.perf_counter_ns
CLOCK = SimpleNamespace(domain=cmd.KEY[4],now_ns=NOW)
SOURCES = {k:dict(v,max_age_ns=40*UNIT) for k,v in cmd.SOURCES.items()}
POLICY = data.acl.d.Policy('acl','inventory',15*UNIT)
SERVICE = cmd.SOURCE, 12*UNIT


def fixture(x, origin):
    if isinstance(x,list):
        return [fixture(i,origin) for i in x]
    if not isinstance(x,dict):
        return x
    return {k:(origin+UNIT*v if k.endswith('_ns') and type(v)==int else fixture(v,origin))
            for k,v in x.items()}


def release(proc):
    proc.stdin.write(b'release\n')
    proc.stdin.flush()
    proc.wait(timeout=8)
    if proc.returncode:
        raise ValueError('worker failed')
    return int(proc.stdout.readline())


def trial(q, state, proc):
    # The worker does not receive a phase, mode, time, prediction or score.
    proc.stdin.write(b'unit\n')
    proc.stdin.flush()
    ready = int(proc.stdout.readline())
    tee = hand.Tee(CLOCK)
    epoch = NOW()-8*UNIT
    key = cmd.KEY
    roster = [dict(cmd.binding_fields(key),origin_ns=epoch,period_ns=10*UNIT,tick_count=1)]
    guard = cmd.c.CommandCohort([key],SOURCES,POLICY,*SERVICE)
    name = key[-1]
    identity = ('op-'+name+'-1',1,name+'-1-invocation',name+'-1-job',name+'-1-process','call-1-0')
    lease = SingleUse(key[:5],key[-1],identity,proc)
    observed = None
    for _, event in data.series(q):
        if event['source_id'] == cmd.SOURCE:
            observed = tuple(event['body'][k] for k in
                             ('operation_id','operation_version','root','job','process','tx'))
        if not tee.register(json.dumps(fixture(event,epoch))):
            raise ValueError('unexpected input loss')
    live = cmd.c.live(roster,SOURCES,tee.issuer,POLICY,*SERVICE)
    issued = next(live)
    pin = hand.decision_digest(issued)
    raw = (json.dumps(issued)+'\n').encode()
    finished = None
    if state != 'active':
        finished = release(proc)
        if state == 'reported':
            end = fixture(cmd.capture(ref='end',active=False,asof_ns=10),epoch)
            end['body']['asof_ns'] = finished
            if not tee.register(json.dumps(end)):
                raise ValueError('lost completion')
        if state == 'gap':
            tee.register(failure='known_gap')
    # Same intended delay for each arm. The actual elapsed time is recorded.
    delay = issued['issued_ns'] + 10_000_000 - NOW()
    if delay > 0:
        time.sleep(delay/1e9)
    row, = hand.receive(io.BytesIO(raw),roster,guard,tee.recipient,'local-recipient',LIMIT)
    retained, checked = lease.verify(row,pin,observed,proc,NOW)
    if finished is None:
        finished = release(proc)
    tick = issued['tick_ns']
    return dict(phase=q, state=state, ready=ready-tick, issued=issued['issued_ns']-tick,
                finished=finished-tick, received=row['received_ns']-tick,
                checked=row['checked_ns']-tick, final=checked-tick, reason=row['reason'],
                original=issued['phases'], receipt=row['phases'], retained=retained)


def main():
    cases = [(q,s) for q in cmd.ALL for s in ('active','reported','gap','silent')]*6
    random.Random(4401).shuffle(cases)
    for i, (q,s) in enumerate(cases):
        with subprocess.Popen([sys.executable,'-I','-S','-B',str(HERE/'worker.py')],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
            try:
                record = trial(q,s,proc)
            except Exception:
                print(json.dumps(dict(index=i,state=s,phase=q,incomplete=True)),flush=True)
                raise
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
        print(json.dumps(dict(index=i,**record),sort_keys=True),flush=True)


if __name__ == '__main__':
    main()
