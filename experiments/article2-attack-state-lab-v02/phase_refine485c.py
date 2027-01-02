"""Refine only the undecided answers of 369 with out-of-line evidence.

Calibration receives labels; the consumer receives only statements already
available before the current response. A correction cannot feed itself.
"""
from collections import defaultdict
from dataclasses import dataclass

from phase_request_graph402 import _check_op, _check_code


METHODS = ('legacy','agreement','joint','suffix','phase','context')


def _valid(mask):
    return type(mask) is int and 0<mask<=63


def _keys(op, before, masks):
    _check_op(op)
    if type(before) is not tuple or len(before)!=2:
        raise ValueError('bad preceding operation')
    last,k = before
    if last is None:
        if k is not None:
            raise ValueError('unexpected completion')
    else:
        _check_op(last)
        _check_code(k)
    if type(masks) is not tuple or len(masks)!=3 or not all(map(_valid,masks)):
        raise ValueError('bad observation')
    base,p,d = masks
    # Deliberately omit the preceding operation from joint. Context
    # is a frequency control without either new machine's predictions.
    return ((base,op,p,d),(base,op,d),(base,op,p),(base,op,before))


class Evidence:
    def __init__(self):
        self.votes = [defaultdict(lambda: defaultdict(set)) for _ in range(4)]

    def add(self, archive, record, op, before, masks, truth):
        if (archive not in ('r04','r05') or type(record) is not int or record<0 or
                type(truth) is not int or not 0<=truth<6):
            raise ValueError('invalid calibration')
        for table,key in zip(self.votes,_keys(op,before,masks),strict=True):
            if key[0].bit_count()>1:
                table[key][1<<truth].add((archive,record))

    def freeze(self):
        rows = []
        for j,table in enumerate(self.votes):
            decisions = {}
            for key,by_phase in table.items():
                if len(by_phase)!=1:
                    continue
                true,ids = next(iter(by_phase.items()))
                if not true&key[0] or {a for a,_ in ids}!={'r04','r05'}:
                    continue
                if j==0 and not key[2]==key[3]==true:
                    continue
                if j in (1,2) and key[-1]!=true:
                    continue
                decisions[key]=true
            rows.append(decisions)
        return Refiner(tuple(rows))


@dataclass(frozen=True)
class Refiner:
    rows: tuple

    def choose(self,op,before,masks):
        keys = _keys(op,before,masks)
        base,p,d = masks
        if base.bit_count()==1:
            return (base,)*len(METHODS)
        answer = [base, p if p==d and p.bit_count()==1 and p&base else base]
        for table,key in zip(self.rows,keys,strict=True):
            choice = table.get(key,base)
            if choice!=base and (not _valid(choice) or choice.bit_count()!=1 or not base&choice):
                raise ValueError('not a refinement')
            answer.append(choice)
        return tuple(answer)
