"""Reconstruct service-side decisions from the sealed, label-free call history."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
sys.path.insert(0,str(HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'))
from phase_request_exclusions import Stream
from verify425 import _operation


def _check(ok, reason):
    if not ok:
        raise ValueError('431: '+reason)


def _identity(key):
    return (type(key) is tuple and len(key)==2
            and all(type(x) is int and x>0 for x in key))


class _History:
    """Replay only the requests previously visible to each independent cursor."""
    def __init__(self, parameters):
        self.service = Stream(*parameters)
        self.client = [[Stream(*parameters) for _ in range(5)] for _ in range(3)]
        self.missing = None

    def issue(self, rank, method, op, skip):
        if self.missing is not None:
            previous, arguments, code = self.missing
            _check(previous+1==rank and not skip, 'invalid gap')
            for streams in self.client:
                for stream, status in zip(streams[2:4], (None,code), strict=True):
                    stream.issue(previous,*arguments)
                    stream.finish(status)
            self.missing = None
        server = self.service.issue(rank,method,op)
        groups = []
        for streams in self.client:
            clean,hole,typed,prior,carry = streams
            baseline = clean.issue(rank,method,op)
            middle = (None,)*3 if skip else tuple(s.issue(rank,method,op) for s in
                                                 (hole,typed,prior))
            groups.append((baseline,*middle,carry.issue(rank,method,op),server))
        return tuple(groups)

    def complete(self, rank, method, op, position, skip, client_code, service_code):
        self.service.finish(service_code)
        if skip:
            self.missing = rank,(method,op),service_code
        for shift,streams in zip((None,13,9),self.client,strict=True):
            lost = shift is not None and (position+shift)%32<4
            visible = None if lost else client_code
            streams[0].finish(visible)
            if not skip:
                for s in streams[1:4]:
                    s.finish(visible)
            streams[4].finish(service_code if skip else visible)


def audit(row,parameters):
    """Check all direct and reconstructed histories before consulting labels."""
    seen, keys = set(),set()
    for jobs in row['jobs']:
        previous = None
        position = 0
        for job in jobs:
            key = job['key']
            _check(_identity(key) and key not in keys,'invalid or duplicate job key')
            keys.add(key)
            history = None if parameters is None else _History(parameters)
            for rank,call in enumerate(job['calls']):
                ticket,route,sent,placed,back,client_code,client_masks = call
                _check(ticket not in seen,'duplicate ticket')
                seen.add(ticket)
                observed_route,arrived,(delivered,ready),process = row['checked'][ticket]
                bound,index,op,begin,issued,masks,service_code,completed = row['monitor'][ticket]
                done = row['done'][ticket]
                _check(_identity(bound) and bound==key and type(index) is int and index==rank,
                       'incorrect job or rank')
                method = route[1]
                _check(route==observed_route and _operation(observed_route)==op
                       and method==('POST' if op in ('O','H','J') else 'GET'),
                       'inconsistent observed operation')
                times = (sent,placed,arrived,begin,issued,ready,process,completed)
                _check(all(type(t) is int for t in (*times,done,back))
                       and all(a<=b for a,b in zip(times,times[1:]))
                       and completed<=min(done,back) and (previous is None or previous<=begin),
                       'inconsistent clock order')
                _check(type(client_masks) is tuple and delivered==client_masks,
                       'different client estimates at service')
                if history is None:
                    _check(masks==client_masks==(),'nonempty control')
                else:
                    skip = position%16==9
                    expected = history.issue(rank,method,op,skip)
                    _check(type(masks) is tuple and masks==expected
                           and all(type(group) is tuple and all(
                               m is None or type(m) is int and 1<=m<=63 for m in group)
                                   for group in masks),'unexpected mask or missing observation')
                    _check(len(client_masks)==4 and all(type(x) is int and 1<=x<=63 for x in client_masks)
                           and expected[0][0]==expected[0][-1]==client_masks[2]
                           and expected[1][0]==client_masks[3],'different 369 baseline')
                # The current status cannot enter any issue() above.
                _check(type(service_code) is type(client_code) is int
                       and service_code==client_code,'different response codes')
                if history is not None:
                    history.complete(rank,method,op,position,skip,client_code,service_code)
                previous = completed
                position += 1
    _check(all(seen==row[k].keys() for k in ('monitor','checked','done')),
           'unmatched ticket sets')
    return len(seen)
