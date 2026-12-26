"""Join sealed forecasts with references and verify exposed clocks separately."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import base64
import sys
import zlib
import live204 as live
import score202c as past
from predict204 import m, MODES, HERE, LAB, archives, check, c, save, digest, Hint
from live204 import p, Work, Intake, Link, Query
from phase_request_history import LIMIT
from score200c import unpack
from score202 import b

SEAL = '4e1b237ff6152c41fedbf52313db3c7bf4f6a15d5d81a0ce8b0eb26ef8f13685'
RAW = '0747f1de36fa4fd78d57fd52659d547f2affc1359328c67cb8f9a3a8d9275625'


def markers(column,n):
    raw = zlib.decompress(base64.b64decode(column,validate=True))
    check(len(raw)==n and max(raw)<=7)
    return list(map(p.decoded,raw))


def assess(cell,q,first,base,ev,k):
    primary,opposite,empty = [ev.variants(v)[k] for v in base]
    guard = ev.variants(base[0])[0]
    for key in ('all',f'q{q}',*([f'first_q{q}'] if first else [])):
        target = cell[key]
        b.add(target,q,primary,opposite)
        truth = 1<<q
        target.update(no_channel=int(empty==truth),no_channel_excluded=int(not empty&truth),
                      extra_excluded=int(bool(guard&truth) and not primary&truth),
                      all_correct=int(primary==opposite==empty==truth),
                      any_excluded=int(not primary&opposite&empty&truth))
    return primary,opposite,empty


def evaluate(folder,root,doc):
    check(digest(HERE/'sealed202c.json')==past.SEAL)
    prev = c.read('sealed202c')['records']
    counts = defaultdict(lambda:defaultdict(Counter))
    for i,rec in enumerate(archives.m.source(root)):
        refs = b.reference(rec)
        first = b.firsts(rec,refs)
        pairs,_ = b.groups(refs)
        n = len(refs)
        for mode in MODES:
            label = f'{mode}/{i}'
            col,*raw = doc['records'].pop(label)
            obs = markers(col,n)
            guesses = list(zip(*(unpack({'masks':v},n) for v in raw),strict=True))
            before = prev.pop(label)
            check(bytes(v[0] for v in guesses)==unpack({'masks':before[3]},n))
            expected = unpack({'masks':before[4]},n)
            for k,name in enumerate(p.NAMES):
                cell = counts[f'r08b/{mode}/{name}']
                masks = [assess(cell,r[3],j in first,guesses[j],obs[j],k) for j,r in enumerate(refs)]
                if k==0:
                    check(bytes(v[0] for v in masks)==expected)
                for q,left,right,_ in pairs:
                    good = [int(x==1 and y==1<<q)
                            for x,y in zip(masks[left],masks[right],strict=True)]
                    for key in ('pairs',f'pair_q{q}'):
                        cell[key].update(n=1,correct=good[0],worst=min(good[:2]),all_correct=min(good))
    check(not doc['records'] and not prev)
    # Legacy data have no channel-absent column, use only both recorded alternatives.
    for part,key,rec,raw,modes in p.prior.prev.p.archives_with_forecasts(folder,root):
        if part=='r08b':
            continue
        rows,labels,_ = archives.frozen.c.model.w.p.assigned(rec)
        check(rows==raw)
        obs = markers(doc['legacy'].pop(key),len(raw))
        for mode,pred in modes.items():
            for j,(q,base,ev) in enumerate(zip(labels,pred,obs,strict=True)):
                choices = list(zip(*(ev.variants(v) for v in base),strict=True))
                for name,(x,y) in zip(p.NAMES,choices,strict=True):
                    cell = counts[f'{part}/{mode}/{name}']
                    for metric in ('all',f'q{q}'):
                        target = cell[metric]
                        b.add(target,q,x,y)
                        target['extra_excluded'] += int(bool(choices[0][0]&(1<<q)) and not x&(1<<q))
    check(not doc['legacy'])
    old = c.read('score202b')['archives']
    for label,cell in counts.items():
        part,mode,name = label.split('/')
        if part!='r08b' and name=='guard':
            for key,summary in cell.items():
                check(all(summary[metric]==n for metric,n in old[f'{part}/{mode}/two'][key].items()))
        cell['gates'] = b.gates(cell)
    return counts


def local():
    check(digest(HERE/'live204.json')==RAW)
    log = c.read('live204')
    check(log['pins']==live.pins())
    tables = p.restore(c.read('model204'))
    totals = defaultdict(Counter)
    samples = defaultdict(list)
    previous = 0
    for i,((n,hidden,rep),seq) in enumerate(zip(live.design(),log['records'],strict=True)):
        check(len(seq)==4)
        scores = {fault:p.StartGuard(tables) for fault in ('intact','missing','one401','one500')}
        alerts = Counter()
        last = None
        for j,(work,first,control,run) in enumerate(seq):
            w = Work(*work)
            check(w==Work(f's{i}',f'task{i}',1,str(i*4+j),live.ROUTE[j],j) and first==(rep+j)%2)
            for data in ((run,control) if first else (control,run)):
                ts,count,deposited,_ = data
                check(len(ts)==7 and previous<=ts[0] and ts==sorted(ts) and count==n)
                check(deposited==n*(10000*w.service+100*j+1)+n*(n-1)//2)
                previous = ts[-1]
            t,_,_,(base,ev,out) = run
            z,_,_,blank = control
            check(blank is None and (last is None or t[1]-last<=LIMIT))
            last = t[1]
            check(out==list(p.decoded(ev).variants(base)))
            elapsed,span = t[2]-t[0],z[4]-z[0]
            strict = t[2]<t[4] and elapsed<min(span,LIMIT)
            for key in ('all',str(n)):
                totals[key].update(n=1,strict=int(strict),pre_call=int(t[2]<t[3]),
                    timely_pre_call=int(strict and t[2]<t[3]),within=int(elapsed<LIMIT))
                for name,value in [('issued',elapsed),('control',span),('used',t[4]-t[0]),
                                   ('closed',t[-1]-t[0])]:
                    samples[f'{key}/{name}'].append(value)
            field = Hint(w.request,w.session,'GET',w.service) if hidden else Intake(
                Query(w.request,w.session,w.resource,'GET'),w.service)
            for fault,guard in scores.items():
                evidence, = guard.begin(t[1],(field,),complete=True)
                if fault=='intact':
                    check(p.flag(evidence)==ev)
                code = int(fault[-3:]) if fault.startswith('one') and j==1 else 200
                check(guard.close((Link(w.request,w.session),),{} if fault=='missing'
                                  else {w.request:code},verified=True))
                for k,mask in zip(p.NAMES,evidence.variants(base),strict=True):
                    label = f'{fault}/{k}'
                    alerts[label] |= int(not mask&1)
                    totals[label].update(n=1,correct=int(mask==1),excluded=int(not mask&1),
                       ambiguous=int(mask.bit_count()!=1),timely_correct=int(mask==1 and strict),
                       timely_wrong=int(not mask&1 and strict))
        for label,alarm in alerts.items():
            totals[label].update(tasks=1,alarm=alarm)
    return dict(counts=totals,median_ns={k:median(v) for k,v in samples.items()})


def score(folder,root):
    check(digest(HERE/'sealed204.json')==SEAL)
    doc = c.read('sealed204')
    check(doc['model']==live.MODEL and doc['pins']==p.pins())
    return dict(seal=SEAL,live=RAW,local=local(),counts=evaluate(folder,root,doc),
                independent_delivery=None,external_incidents=None)


if __name__=='__main__':
    save('score204',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
