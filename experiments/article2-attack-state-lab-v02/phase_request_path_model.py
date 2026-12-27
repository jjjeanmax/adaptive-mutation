"""Evaluate the frozen phase tree from one prior, validated task history.

Same fields and integer cuts as signature/TaskModel. A bounded cache holds
only translations of immutable histories within the current model instance.
"""
from functools import lru_cache

from phase_request_task_intake import TaskModel, UNKNOWN, operation
from phase_request_handler_history import COUNT
from phase_request_two_lines import METHOD, DEPTH, winner, apply


def feature(i,history,verb,service,kind):
    """Project one coordinate without allocating the complete feature vector."""
    if i==0:
        return verb
    if i<=2:
        n = 0
        for v,_,k in reversed(history):
            if (v!=verb if i==1 else k//COUNT!=service):
                break
            n += 1
            if n==(4 if i==1 else 6):
                break
        return n
    if i<15:
        d,which = divmod(i-3,3)
        if d>=len(history):
            return -1
        v,z,k = history[-1-d]
        return v if which==0 else z if which==1 else int(k//COUNT==service)
    if i<23:
        target = (i-15)%4
        prior = None
        for v,z,_ in reversed(history):
            if (v==1 if i<19 else v!=prior):
                if not target:
                    return z if i<19 else v
                target -= 1
            prior = v
        return -1
    if i<33:
        band,which = divmod(i-23,5)
        part = history[-12:] if band else history[-4:]
        if not which:
            return len({r[2]//COUNT for r in part})
        if which==1:
            return sum(r[0] for r in part)
        return sum(r[1]==which-2 for r in part)
    offset,value = divmod(i-33,COUNT)
    if not offset:
        return int(kind==value)
    return int(offset<=len(history) and history[-offset][2]%COUNT==value)


class PathModel:
    """Same trusted-history interface as TaskModel. No preparation per group."""
    def __init__(self,model):
        TaskModel(model)  # validate all branches, leaves, thresholds and vocabulary
        common = model['threshold']
        nodes = []
        for row in model['phase']:
            if row[0]==-1:
                vote = winner(row[1:])
                nodes.append((-1,(apply(vote,common),apply(vote,81))))
            else:
                nodes.append(tuple(row))
        tree = tuple(nodes)

        @lru_cache(maxsize=16384)
        def walk(history,verb,service,kind):
            if not kind and not any(row[2]%COUNT for row in history[-4:]):
                return UNKNOWN
            node = tree[0]
            while node[0]!=-1:
                i,cut,left,right = node
                v = feature(i,history,verb,service,kind)
                node = tree[left if 2*v<=cut else right]
            return node[1]
        self.walk = walk

    def infer(self,history,method,service,kind):
        if (type(history) is not tuple or len(history)>DEPTH
                or not operation(method,service,kind)):
            return UNKNOWN
        return self.walk(history,METHOD[method],service,kind)
