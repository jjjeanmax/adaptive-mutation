"""Only after locking the outputs, attach the two reference sequences."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
import zlib

from capture403 import records, require
from capture436 import matches
from phase_session_placement439 import NAMES, MODES


def bucket():
    return {m:{k:Counter() for k in NAMES} for m in MODES}


def single(masks,lane,bit,timely,reserve):
    own,other = masks[lane],masks[1-lane]
    exact = int(own==bit and not other)
    return (exact,exact*timely,exact*reserve,int(not own),
            int(not (own|other)&bit),int(not own&bit))


def evaluate(forecasts,lane,q,timely,reserve):
    grid = []
    for mode,row in zip(MODES,forecasts,strict=True):
        line = []
        for arm,masks in zip(NAMES,row,strict=True):
            require(len(masks)==2 and all(type(m) is int and 0<=m<=63 for m in masks)
                    and any(masks))
            line.append(single(masks,lane,1<<q,timely,reserve))
        grid.append(line)
    return grid


def add(groups,labels,first,second=None):
    banks = [groups[k] for k in labels]
    for i,mode in enumerate(MODES):
        base = first[i][0]
        if second is not None:
            base = merge(base,second[i][0])
        for j,arm in enumerate(NAMES):
            v = first[i][j]
            if second is not None:
                v = merge(v,second[i][j])
            exact,timely,reserve,wrong,excluded,joint = v
            entry = dict(n=1,exact=exact,timely=timely,reserve=reserve,wrong=wrong,
                         excluded=excluded,joint_excluded=joint,
                         gain=int(exact>base[0]),lost=int(exact<base[0]),
                         new_wrong=int(wrong>base[3]),new_excluded=int(excluded>base[4]),
                         new_joint=int(joint>base[5]))
            for bank in banks:
                bank[mode][arm].update(entry)


def merge(x,y):
    return tuple((min if i<3 else max)(u,v) for i,(u,v) in enumerate(zip(x,y)))


def score(packed,pins,smoke):
    groups = defaultdict(bucket)
    timing = Counter()
    refs = zip(records(),records(True),strict=True)
    for data,pin in zip(packed,pins,strict=True):
        raw = zlib.decompress(data)
        require(sha256(raw).hexdigest()==pin)
        name,flip,calls,rows = json.loads(raw)
        (src,key,lines),(src2,key2,truth) = next(refs)
        require(src==src2==name and key==key2)
        decisions = [[],[]]
        opened = [False,False]
        prev = None
        pending_h = False
        for seq,(call,row) in enumerate(zip(calls,rows,strict=True),1):
            side,method,op,status = call
            lane,result,usable,switch,start,read,done,room,at,forecasts = row
            k = len(decisions[side])
            addr,kind,ref = lines[side][k]
            require(side==lane^flip and (method,op,status)==(addr[1],kind,ref)
                    and ref==result and usable==(opened[side] and op in 'CHJR')
                    and switch==(usable and prev!=side))
            if op in 'GO':
                opened[side] = op=='O' and status==200
                if opened[side]:
                    prev = side
            if usable:
                prev = side
            require(start<=at and start<=read<=done and room>=0)
            slack = min(250000000,room,read-start)-(at-start)
            timely,reserve = int(slack>0),int(slack>50000)
            timing.update(dict(n=1,in_time=timely,reserve=reserve,
                               before_read=int(at<read),within_250=int(at-start<250000000),
                               before_control=int(at-start<room),session=int(usable),
                               switch=int(switch),missing=int(seq%4==0 and usable)))
            q = truth[side][k]
            labels = ['all','q'+str(q),name,'session' if usable else 'without']
            if side==0:
                labels.append('routine')
            if switch:
                labels.append('switch')
            if usable and seq%4==0:
                labels.append('missing')
            if side:
                if k and q!=truth[side][k-1]:
                    labels += ['change','change_q'+str(q)]
                    pending_h = q==4
                if pending_h and op=='H':
                    labels.append('first_H')
                    pending_h = False
            for base,private,previous,placed,gap,control in forecasts:
                require(private==placed and placed==(control if usable else base)
                        and gap==(base if seq%4==0 else placed))
            grid = evaluate(forecasts,lane,q,timely,reserve)
            add(groups,labels,grid)
            decisions[side].append((grid,usable))
        require(list(map(len,decisions))==list(map(len,truth))==list(map(len,lines)))
        for i,j in matches(lines):
            left,a = decisions[0][i]
            right,b = decisions[1][j]
            require(not truth[0][i])
            q = truth[1][j]
            labels = ['pair_all','pair_q'+str(q)]
            if q:
                labels += ['pair_diff','pair_'+name,'pair_sessions_'+str(int(a)+int(b))]
                if q==4 and a and b:
                    labels.append('pair_q4_both')
            add(groups,labels,left,right)
    if not smoke:
        require(next(refs,None) is None)
        for group,n in (('all',202466),('pair_all',41295),('pair_diff',40411)):
            require(groups[group]['full']['agree']['n']==n)
    return dict(groups=groups,timing=timing)
