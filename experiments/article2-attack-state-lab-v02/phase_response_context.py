"""Passive two-point classifier on one locally ordered serial stream.

Caller owns task binding and revocation. No caller/episode IDs or time
intervals are statistical inputs. No forecasting after revocation.
"""
from collections import defaultdict,deque
from phase_lane_links import category,check,UNKNOWN

DUE = 250_000_000
WAIT = 20_000_000
AFTER = 2
LENGTHS = (0,1,2,4,8,16)


def symbol(method,status):
    check(type(method) is int and method in (-1,0,1))
    check(type(status) is int and (status==0 or 100<=status<=599))
    return (method+1)*4+category(status)


def keys(history,mode):
    check(type(mode) is int and mode in (0,1,AFTER))
    data = bytes(history)
    check(all(u<12 for u in data) and len(data)<=16)
    for k in LENGTHS:
        if k>len(data):
            return
        yield bytes([mode])+data[len(data)-k:]


class Counts:
    def __init__(self):
        self.bins = defaultdict(lambda:[0]*6)

    def update(self,history,mode,label):
        check(type(label) is int and 0<=label<6)
        for k in keys(history,mode):
            self.bins[k][label] += 1

    def export(self):
        return {k.hex():v.copy() for k,v in self.bins.items()}


class ResponseModel:
    def __init__(self,table):
        self._data = {}
        for raw,row in table.items():
            k = bytes.fromhex(raw)
            check(1<=len(k)<=17 and len(k)-1 in LENGTHS and k[0] in (0,1,AFTER))
            check(len(row)==6 and all(type(v) is int and v>=0 for v in row))
            check(sum(row)>0 and all(v<12 for v in k[1:]) and k not in self._data)
            self._data[k] = (sum(row)+8,tuple(row))

    def predict(self,history,mode):
        p = [1/6]*6
        for k in keys(history,mode):
            item = self._data.get(k)
            if item is None:
                break
            total,row = item
            p = [(v+8*b)/total for v,b in zip(row,p)]
        h = max(p)
        return (p.index(h) if len(history)>=2 and h>=.95 else UNKNOWN,round(h*10000))


class ResponseLane:
    """One owner lock across prediction and local registration, supplied by dispatcher."""

    def __init__(self,model):
        self._model = model
        self._history = deque(maxlen=16)
        self._open = self._ticket = None
        self._last = -1
        self._valid = True

    def _time(self,at):
        check(self._valid)
        self._valid = False
        check(type(at) is int and 0<=at and self._last<=at)
        self._last = at

    def enter(self,at,method):
        self._time(at)
        check(self._open is None and type(method) is int and method in (0,1))
        self._ticket = None
        self._open = (at,method)
        result = self._model.predict(self._history,method)
        self._valid = True
        return result

    def returned(self,at,start,status):
        self._time(at)
        check(self._open is not None and type(start) is int and
              start==self._open[0] and start<at)
        self._history.append(symbol(self._open[1],status))
        self._open = None
        self._ticket = object()
        self._due = at+WAIT
        self._limit = at+DUE
        self._valid = True
        return self._ticket

    def alarm(self,at,ticket):
        self._time(at)
        result = None
        if ticket is not None and ticket is self._ticket and self._open is None:
            if at>=self._due:
                self._ticket = None
                if at<self._limit:
                    result = self._model.predict(self._history,AFTER)
        self._valid = True
        return result

    def cancel(self):
        self._ticket = None
        self._valid = False
