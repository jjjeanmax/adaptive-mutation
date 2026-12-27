"""Passive archive adapter. Evaluation labels are opened only by score246."""
from base64 import b64encode,b64decode
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

import capture221 as a
import capture232 as earlier
import capture242 as local
import compare240 as old
import live244 as replay
import fit222 as p
from capture221 import HERE, LAB, check, verify_or_write
from phase_request_post_open import (Access, Evidence, Attempt, develop, profiles,
                                    record, GAP, ARMS, BOTH)
from phase_request_handler_history import handler
from phase_request_two_lines import Track, append, status_ok

PATH = HERE/'forecasts246.json'
MODES = ('clean','both_bursts')
BASE232 = '60d05acdf8ef864e05c07497139de7b0aaea66a4b2d97e85e771a8db1d56af12'
BASE242 = '5dbc7801174509ef3d300e38899445c42e67c58eb9c892668f2f68aa4b24a09f'


def pins():
    paths = [HERE/name for name in ('PLAN246.md','capture246.py','capture221.py',
             'measure138.py','prepare135.py','fit222.py','ownership108.py')]
    paths += [LAB/('phase_request_'+n+'.py') for n in ('post_open','handler_history','two_lines')]
    return {f.name:a.c.digest(f) for f in (*paths,earlier.SEAL,local.DEST)}


def item(objects,site,kind,path):
    number = objects.setdefault((site,path),len(objects)) if kind else None
    return Access(site,kind,number)


def training(folder,mode):
    for part in ('train','validation'):
        for i,r in enumerate(a.source(folder,part)):
            refs = a.ARCH.p.targets(r)
            loss = iter(a.ARCH.m.losses(a.N[part],mode.removeprefix('both_'),i))
            lines = [Attempt(),Attempt()]
            objects = {}
            for at,j,data,status in p.timed(r):
                if j is None:
                    continue
                method,site,kind = data
                missing = next(loss)
                x = item(objects,site,0 if missing else kind,r['events'][j]['path'])
                owner,phase = refs[j]
                if owner is None:
                    lines = [Attempt(),Attempt()]
                    continue
                line = lines[owner]
                yield part,r['family'],profiles(line.before(at),method,x),phase if owner else 0
                line.closed(at,[(method,x,None if missing else status)])


def start():
    return {(Track(None),Track(None))}


def eligible(states,at):
    for state in states:
        for i,t in enumerate(state):
            if not t.pending:
                yield state,i,t.history if 0<at-t.last<=GAP else None


def reconcile(states,idx,status):
    check(type(idx) is int and idx in (0,1) and status_ok(status))
    out = {append(s,idx,s[idx]._replace(pending=0))
           for s in states if s[idx].pending in (-1,status)}
    check(out)
    return out


def legacy(r,i,mode,table,base):
    loss = iter(a.ARCH.m.losses(len(base),mode.removeprefix('both_'),i))
    states,objects,rows = start(),{},[]
    last = -1
    for at,j,x,status in p.timed(r):
        check(at>last)
        last = at
        if j is None:
            states = reconcile(states,x,status)
            continue
        method,site,kind = x
        missing = next(loss)
        obs = item(objects,site,0 if missing else kind,r['events'][j]['path'])
        paths = list(eligible(states,at))
        check(paths)
        old_mask = base[len(rows)]
        rows.append(table.compare(old_mask,(profiles(t,method,obs) for _,_,t in paths)))
        # Only after forecasting. A later client reply cannot fill a lost status.
        code = None if missing else status
        states = {append(s,k,Track(record(t,method,obs,code),at,code or -1))
                  for s,k,t in paths}
        check(0<len(states)<=256)
    check(len(rows)==len(base))
    return rows


def bound(r,i,mode,table,base):
    seats,batches = replay.inputs(r,i,mode)
    state = replay.FixedSession(seats,local.h.model(),(object(),object()),2)
    raw = iter(a.ARCH.m.incoming(r))
    lines = [Attempt(),Attempt()]
    rows,objects = [],{}
    for events,owners,close in batches:
        issue = events[-1]
        cut = issue['at']
        before = replay.direct(state,events,owners)
        current = []
        for call,k,answer in zip(issue['calls'],owners,before,strict=True):
            at,(ticket,_,(_,path),method),_ = next(raw)
            check(ticket==call['token'] and at+32==cut and method==call['method'])
            check(not call['kind'] or handler(method,path)==call['kind'])
            obs = item(objects,call['service'],call['kind'],path)
            mask,fixed,_,owner = base[len(rows)]
            check((answer.main,answer.fixed,answer.index+1)==(mask,fixed,owner) and k+1==owner)
            live = state.live.get(call['before'])==k
            prior = lines[k].before(cut) if live else None
            rows.append(table.compare(mask,[profiles(prior,method,obs)]))
            current.append((k,method,obs))
        check(state.close(close))
        by = [[],[]]
        for (k,method,obs),result in zip(current,close['results'],strict=True):
            by[k].append((method,obs,result['status']))
        for line,entries in zip(lines,by,strict=True):
            if entries:
                line.closed(cut,entries)
    check(next(raw,None) is None and len(rows)==len(base))
    return rows


def freeze(rows):
    raw = bytes(x for row in rows for x in row)
    return [len(rows),a.pin(raw),b64encode(zlib.compress(raw,9)).decode('ascii')]


def unpack(entry):
    size,digest,code = entry
    flat = zlib.decompress(b64decode(code,validate=True))
    check(a.pin(flat)==digest and len(flat)==len(ARMS)*size)
    rows = list(zip(*[iter(flat)]*len(ARMS),strict=True))
    for base,x,y,z in rows:
        check(1<=base<=63 and z==(x if x==y else base))
        check(all(m==base or (base & BOTH == BOTH and m in (1,8)) for m in (x,y)))
    return rows


def capture(folder,root):
    seal = pins()
    check(seal[earlier.SEAL.name]==BASE232 and seal[local.DEST.name]==BASE242)
    earlier_data = json.loads(earlier.SEAL.read_bytes())
    short = json.loads(local.DEST.read_bytes())['records']
    tables = {mode:develop(training(folder,mode)) for mode in MODES}
    models = {k:Evidence(v) for k,v in tables.items()}
    at = earlier_data['names'].index('every')
    data = {}
    for part in ('r08b',*a.PARTS):
        records = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        totals = Counter()
        for i,r in enumerate(records):
            for mode in MODES:
                key = f'{part}/{i}/{mode}'
                if part=='r08b':
                    base = old.decode(local.unpack(short[f'{mode}/control/{i}'][0]))
                    rows = bound(r,i,mode,models[mode],base)
                else:
                    base = [x[at] for x in earlier.decode(earlier_data['records'][key])]
                    rows = legacy(r,i,mode,models[mode],base)
                data[key] = freeze(rows)
                check(unpack(data[key])==rows)
                totals[mode] += len(rows)
        check(totals==dict.fromkeys(MODES,6088 if part=='r08b' else a.N[part]))
        print(part,dict(totals),flush=True)
    check(pins()==seal)
    return dict(pins=seal,arms=ARMS,modes=MODES,models=tables,records=data,
                delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(PATH,capture(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
