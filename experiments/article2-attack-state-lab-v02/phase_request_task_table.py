"""Evaluate the frozen tree simultaneously for all calls from one prior history.

Only features for method, service equality and current handler depend on the
next request. This module has no owner labels, phase inputs or I/O. Prepared
values are scoped to one history revision; never carry across tasks.
"""
from typing import NamedTuple
from phase_request_handler_history import signature, COUNT, WIDTH
from phase_request_task_intake import TaskModel, Task, UNKNOWN, operation, valid_job
from phase_request_two_lines import METHOD, DEPTH, GAP, winner, apply


class Prepared(NamedTuple):
    task: Task
    revision: int
    updated: int
    values: tuple | None
    owner: object


class RequestTable:
    def __init__(self,model,services=3):
        if type(services) is not int or not 1<=services<=32:
            raise ValueError('unsupported service vocabulary')
        self.services = services
        self._owner = object()
        self.direct = TaskModel(model)
        self.rules = []
        self.space = len(METHOD)*services*COUNT
        self.any = (1<<self.space)-1
        self.zero = tuple([UNKNOWN]*self.space)
        self.noclass = sum(1<<j for j in range(0,self.space,COUNT))
        for node in model['phase']:
            if node[0]==-1:
                result = winner(node[1:])
                self.rules.append((-1,(apply(result,model['threshold']),apply(result,81))))
            else:
                self.rules.append(tuple(node))
        self.base = WIDTH-5*COUNT
        self.current = {}
        for f in (0,*range(self.base,self.base+COUNT)):
            self.current[f] = sum(1<<j for j in range(self.space)
                                  if (j//(services*COUNT)==1 if f==0 else j%COUNT==f-self.base))
        self.service = tuple(sum(1<<j for j in range(self.space)
                             if (j//COUNT)%services==s) for s in range(services))
        self.empty = self.expand(())

    def expand(self,hist):
        if hist is None:
            return self.zero
        if type(hist) is not tuple or len(hist)>DEPTH:
            raise ValueError('history')
        x = signature(hist,'GET',0,0)
        known = any(row[2]%COUNT for row in hist[-4:])
        pending = [(0,self.any if known else self.any^self.noclass)]
        answer = [UNKNOWN]*self.space
        dynamic = {}
        while pending:
            index,mask = pending.pop()
            node = self.rules[index]
            f = node[0]
            if f==-1:
                while mask:
                    bit = mask & -mask
                    answer[bit.bit_length()-1] = node[1]
                    mask ^= bit
                continue
            _,cut,left,right = node
            if f in self.current:
                lo = 0 if cut<0 else mask if cut>=2 else mask & ~self.current[f]
            elif f in (1,2):
                # min(c, count of leading equal observations) > cut / 2
                n = cut//2+1
                if n<=0:
                    lo = 0
                elif n>min(len(hist),4 if f==1 else 6):
                    lo = mask
                else:
                    if (f,n) not in dynamic:
                        if f==1:
                            val = hist[-1][0]
                            high = (self.current[0] if val else self.any^self.current[0])
                            if any(r[0]!=val for r in hist[-n:]):
                                high = 0
                        else:
                            sid = hist[-1][2]//COUNT
                            high = self.service[sid] if 0<=sid<self.services else 0
                            if any(r[2]//COUNT!=sid for r in hist[-n:]):
                                high = 0
                        dynamic[f,n] = high
                    lo = mask & ~dynamic[f,n]
            elif f in (5,8,11,14) and x[f]!=-1:
                sid = hist[-1-(f-5)//3][2]//COUNT
                equal = self.service[sid] if 0<=sid<self.services else 0
                lo = 0 if cut<0 else mask if cut>=2 else mask & ~equal
            else:
                lo = mask if 2*x[f]<=cut else 0
            if lo:
                pending.append((left,lo))
            if mask!=lo:
                pending.append((right,mask^lo))
        return tuple(answer)

    def prepare(self,task,revision,updated,hist):
        if (not valid_job(task) or type(revision) is not int or revision<0 or
                type(updated) is not int or updated<0):
            raise ValueError('bad scope')
        return Prepared(task,revision,updated,None if hist is None else self.expand(hist),self._owner)

    def select(self,plan,task,revision,tick,method,service,kind):
        if (type(plan) is not Prepared or plan.owner is not self._owner or plan.values is None
                or not valid_job(task) or plan.task!=task
                or type(revision) is not int or plan.revision!=revision
                or type(tick) is not int or tick<=plan.updated
                or not operation(method,service,kind) or service>=self.services):
            return UNKNOWN
        values = plan.values
        if tick-plan.updated>GAP:
            values = self.empty
        return values[(METHOD[method]*self.services+service)*COUNT+kind]
