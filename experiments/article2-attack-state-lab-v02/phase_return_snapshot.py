"""Passive two-lane snapshots. Transport can lose either whole part of a prefix."""
from phase_monitor import STEP, FIRST, require
from phase_return_gap import KEEP, evidence, decide


def validate_part(part, boundary, old=None):
    if (type(part) is not dict or set(part)!={'count','tail'} or type(part['count']) is not int
            or part['count']<0 or type(part['tail']) is not list
            or len(part['tail'])!=min(4,part['count'])):
        return None
    tail=[]
    for e in part['tail']:
        if (type(e) is not list or len(e)!=2 or not all(type(v) is int for v in e)
                or not 0<=e[0]<boundary or not 100<=e[1]<=599
                or tail and e[0]<=tail[-1][0]):
            return None
        tail.append(tuple(e))
    count=part['count']
    if old is not None:
        known,previous,at=old
        diff=count-known
        if diff<0 or boundary<=at:
            return None
        overlap=max(0,len(tail)-diff)
        if overlap and previous[-overlap:]!=tail[:overlap]:
            return None
        if any(t<at for t,_ in tail[overlap:]):
            return None
    return count,tail,boundary


class Snapshot:
    """One trace per bound (session, task). Missing halves never fill each other."""
    def __init__(self, delay_ns):
        require(type(delay_ns) is int and 0<=delay_ns<FIRST*STEP)
        self.delay=delay_ns
        self.entries={}

    def apply(self, ids, tick, packet, original, status, final):
        require(type(tick) is int and tick>=FIRST and type(final) is bool
                and type(original) is int and original in range(7))
        last,parts,ok=self.entries.get(ids,(FIRST-1,[None,None],True))
        require(last+1==tick)
        boundary=tick*STEP-self.delay
        result=original
        if ok and packet is not None:
            ok=(type(packet) is dict and set(packet)=={'until','parts'}
                and type(packet['until']) is int and packet['until']==boundary
                and type(packet['parts']) is list and len(packet['parts'])==2)
            if ok:
                parts=list(parts)
                hist={}
                for j,part in enumerate(packet['parts']):
                    if part is None:
                        continue
                    data=validate_part(part,boundary,parts[j])
                    if data is None:
                        ok=False
                        break
                    parts[j]=data
                    tail=[v for v in data[1] if v[0]>=boundary-KEEP]
                    if tail:
                        hist[j]=tail
                if ok and len(hist)==2:
                    result=decide('cadence',*evidence(hist,boundary),original,status)
        if final:
            self.entries.pop(ids,None)
        else:
            self.entries[ids]=tick,parts,ok
        return result
