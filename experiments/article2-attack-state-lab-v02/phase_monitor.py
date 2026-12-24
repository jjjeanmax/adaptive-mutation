"""Passive task-scoped monitor. No labels, actions or clock interpolation.

A scope is assigned by the trusted observation source. Never combine tasks on
the basis of a shared session or classify a workflow as an incident by default.
All times are integer ns relative to a single task origin at both ends.
"""
from dataclasses import dataclass

from phase_early import Early
from phase_competing import Competing, MODES as COMPETING
from phase_schedule import STEP, DUE, UNKNOWN
from phase_replay.blind_windows import FIELDS, key, require, parse, pack
from phase_observations import observe
from phase_replay.volume_fit import load as load_current
from phase_replay.onset_fit import load as load_onset
from phase_volume import classify

CURRENT = '731f8dce35983a50fec51a093192c1935b48a67900ce1afa364025ce4583f3a0'
ONSET = '6d133ff0d19778bf435db942ca452c494bad66abde8f3435534cfca9f4f541e4'
ALL = tuple(range(6))
FIRST = 4
LAST = 40_000_000


def seconds(t):
    # The frozen feature extractor compares exact grid edges to tick * .05.
    return (t//STEP)*.05 if t%STEP==0 else t/1_000_000_000


def observations(row):
    require(type(row) is dict and set(row)=={'session','task','tick','sources','events','final'})
    ids = key(row)
    i = row['tick']
    require(type(i) is int and FIRST<=i<=LAST and type(row['final']) is bool
            and (i<LAST or row['final']))
    active = row['sources']
    require(type(active) is dict and set(active)==set(FIELDS)
            and all(type(x) is bool for x in active.values()) and type(row['events']) is list)
    first = 0 if i==FIRST else (i-1)*STEP
    events = []
    for e in row['events']:
        require(type(e) is dict and type(e.get('source')) is str and active.get(e['source']))
        src = e['source']
        fields = FIELDS[src] | {'source','received_ns','occurred_ns'}
        require(set(e)==fields or src=='http' and set(e)==fields|{'local_ref'})
        occurs,at = e['occurred_ns'],e['received_ns']
        require(type(occurs) is int and type(at) is int and 0<=occurs<=at and first<=at<i*STEP)
        first = at
        item = {k:e[k] for k in FIELDS[src]}
        if src=='http':
            require(item['method'] in ('GET','POST','other'))
            if 'local_ref' in e:
                ref = e['local_ref']
                require(type(ref) is list and len(ref)==2 and all(type(k) is int and k>=0 for k in ref))
                item['local_ref'] = list(ref)
        item.update(source=src,occurred_s=seconds(occurs),received_s=seconds(at))
        observe(item)
        events.append(item)
    return ids,events


def code(phases):
    require(tuple(phases)==ALL or len(phases)==1 and phases[0] in ALL)
    return UNKNOWN if len(phases)>1 else int(phases[0])


class Monitor:
    """One bounded run with a separate causal history for each task."""
    def __init__(self, mode='agree'):
        self.policy = Competing(mode) if mode in COMPETING else Early(mode)
        self.features, self.models = load_current(CURRENT)
        self.onset = load_onset(ONSET)[2]['onset']
        self.last = {}

    def update(self,row):
        ids,events = observations(row)
        tick,final = row['tick'],row['final']
        require(tick==self.last.get(ids,FIRST-1)+1)
        t = tick*.05
        status,y,z,pair,parts = self.features.cut(ids,t,events,row['sources'])
        answer = classify(self.models,status,y,z,parts,t,constant=True)
        other = self.onset.score(pair)[0]
        confidence = round(answer.probabilities[4]*1_000_000) if answer.probabilities else 0
        return self.issue(row,ids,tick,status,answer,other,confidence,final)

    def issue(self,row,ids,tick,status,answer,other,confidence,final):
        extra = {}
        if self.policy.mode in COMPETING:
            extra['support5'] = round(answer.probabilities[5]*1_000_000) if answer.probabilities else -1
        calls = self.policy.update(ids,tick,code(answer.possible),code(other),confidence,**extra,
                                   available=all(row['sources'].values()),final=final)
        self.last[ids] = -1 if final else tick
        if final:
            self.features.close(ids)
        return dict(session=ids[0],task=ids[1],tick=tick,final=final,mode=self.policy.mode,
                    source=status,responses=[list(r) for r in calls])


@dataclass(frozen=True)
class View:
    possible: tuple
    reason: str
    request_ns: int | None = None
    received_ns: int | None = None
    expires_ns: int | None = None


class Receiver:
    """Expose the current result even when a newer query is still in flight.

    A sample expires at its own cut + DUE. A health signal never renews it.
    Monitor owns source recovery. On a delivery gap discard all estimates
    up to and including the packet revealing the gap. A delayed reply for
    a retired request can arrive once, but it never becomes a current result.
    One object is used per mode and observation block. Close is irreversible.
    """
    def __init__(self,mode='agree'):
        self.mode = mode if mode in COMPETING else Early(mode).mode
        self.entries = {}

    def current(self,session,task,now_ns):
        ids = key(dict(session=session,task=task))
        require(type(now_ns) is int and now_ns>=0)
        if ids not in self.entries:
            return View(ALL,'no_reply')
        tick,at,waiting,retired,view,closed = self.entries[ids]
        require(now_ns>=at)
        if closed or view.expires_ns is None or now_ns<view.expires_ns:
            return view
        return View(ALL,'expired',view.request_ns,view.received_ns,view.expires_ns)

    def receive(self,msg,received_ns):
        require(type(msg) is dict and set(msg)=={'session','task','tick','final','mode',
                                                 'source','responses'} and msg['mode']==self.mode)
        ids = key(msg)
        t,final,status = msg['tick'],msg['final'],msg['source']
        default = (FIRST-1,0,set(),set(),View(ALL,'no_reply'),False)
        last,at,waiting,old,prior,closed = self.entries.get(ids,default)
        require(type(t) is int and FIRST<=t<=LAST and type(final) is bool
                and (t<LAST or final) and type(received_ns) is int and received_ns>=at
                and received_ns>=t*STEP and not closed and t>last
                and status in ('observed','empty_window','recovering','missing_source')
                and type(msg['responses']) is list)
        gap = t!=last+1
        retired = old.copy()
        if gap:
            # Missing packets may have answered any older pending request.
            # Only the preceding two ticks can still appear in this packet.
            retired.update(waiting)
            retired.update(range(max(last+1,t-2),t))
        pending = {t} if gap else waiting|{t}
        view = prior
        for reply in msg['responses']:
            require(type(reply) is list and len(reply)==3)
            start,q,why = reply
            require(type(start) is int and (start in pending or start in retired) and 0<=t-start<=2
                    and type(q) is int and 0<=q<=UNKNOWN)
            if status=='missing_source':
                require(q==UNKNOWN and why=='missing_source')
            elif q==UNKNOWN:
                require(why=='uncertain' and t>start or why=='no_followup' and final
                        or why=='competing' and self.mode in COMPETING and status=='observed')
            else:
                require(status==why=='observed')
            if start in retired:
                retired.remove(start)
                continue
            pending.remove(start)
            cut = start*STEP
            if view.request_ns is None or cut>view.request_ns:
                view = View(ALL if q==UNKNOWN else (q,),why,cut,received_ns,cut+DUE)
        require(not pending if final or status=='missing_source' else all(k>t-2 for k in pending))
        if final or status=='missing_source':
            retired.clear()
        if final:
            view = View(ALL,'observation_ended',received_ns=received_ns)
        elif gap:
            retired.update(pending)
            pending.clear()
            view = View(ALL,'delivery_gap',received_ns=received_ns)
        elif status in ('missing_source','recovering'):
            view = View(ALL,status,t*STEP,received_ns)
        retired = {k for k in retired if k>t-2}
        self.entries[ids] = (t,received_ns,pending,retired,view,final)
        return self.current(*ids,received_ns)


def serve(src,dest,mode='agree'):
    """Only observations enter the process. A rejected row must be resubmitted."""
    engine = Monitor(mode)
    for line in src:
        try:
            require(line.endswith(b'\n'))
            msg = engine.update(parse(line))
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
            msg = dict(status='invalid_record',possible=list(ALL))
        dest.write(pack(msg))
        dest.flush()
    if any(v!=-1 for v in engine.last.values()):
        raise ValueError('incomplete task stream')


if __name__=='__main__':
    import argparse
    import sys
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--mode',choices=('agree','three','four','both','persistent',*COMPETING),default='agree')
    serve(sys.stdin.buffer,sys.stdout.buffer,cli.parse_args().mode)
