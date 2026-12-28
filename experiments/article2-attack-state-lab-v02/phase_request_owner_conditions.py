"""Passive interpretation of a small subset of owner conditions.

No interpreter, network, file access or execution of the supplied text.
Only attested complete snapshots for one request. The adapter verifies the
origin and applicability of the rule and every supplied context value.
"""
from datetime import datetime
import ipaddress
import math
import re

from phase_request_owner_relation import relation, UNKNOWN, ABSENT, PRESENT


ID = r'[a-zA-Z_]\w*'
STAMP = r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)'


def _check(ok):
    if not ok:
        raise ValueError('unsupported value')


def condition(condition, model, observed):
    """Report unknown for all missing, malformed or unsupported evidence."""
    try:
        name = condition['name']
        fixed = condition.get('context',{})
        _check(type(observed) is dict and type(fixed) is dict)
        if name=='$expression':
            rule = fixed['expression']
            pair = re.fullmatch(r"("+ID+r")\s*==\s*'([^'\\\n]*)'",rule)
            _check(pair and fixed['parameters']=={pair[1]:'string'})
            value = observed[pair[1]]
            _check(type(value) is str)
            return PRESENT if value==pair[2] else ABSENT

        spec = model['conditions'][name]
        expr = spec['expression'].strip()
        _check(len(expr)<=512 and spec['name']==name)
        types = spec['parameters']
        values = {**observed,**fixed}

        def read(k):
            return values[k],types[k]['type_name'].removeprefix('TYPE_NAME_')

        def numeric(k):
            value,kind = read(k)
            if kind=='INT':
                _check(type(value) is int and -(2**63)<=value<2**63)
                return value
            _check(kind=='DOUBLE' and type(value) in (float,int)
                   and abs(value)<2**53 and math.isfinite(value))
            return float(value)

        def moment(k):
            value,kind = read(k)
            _check(kind=='TIMESTAMP' and re.fullmatch(STAMP,value))
            return datetime.fromisoformat(value.replace('Z','+00:00'))

        if hit:=re.fullmatch(rf'({ID})\s*<\s*({ID})\s*\+\s*({ID})',expr):
            raw,kind = read(hit[3])
            duration = re.fullmatch(r'(\d{1,10})(h|m|s|ms|us)',raw)
            _check(kind=='DURATION' and duration)
            units = {'h':3600000000,'m':60000000,'s':1000000,'ms':1000,'us':1}
            delta = moment(hit[1])-moment(hit[2])
            micros = (delta.days*86400+delta.seconds)*1000000+delta.microseconds
            result = micros < int(duration[1])*units[duration[2]]
        elif hit:=re.fullmatch(rf'({ID})\["({ID})"\]\s+in\s+({ID})',expr):
            mapping,m = read(hit[1])
            choices,l = read(hit[3])
            _check(m=='MAP' and l=='LIST' and type(mapping) is dict and type(choices) is list)
            _check(all(types[k]['generic_types']==[{'type_name':'TYPE_NAME_STRING'}]
                       for k in (hit[1],hit[3])))
            _check(type(mapping[hit[2]]) is str and all(type(i) is str for i in choices))
            result = mapping[hit[2]] in choices
        elif hit:=re.fullmatch(rf'({ID})\.in_cidr\(({ID})\)',expr):
            who,t = read(hit[1])
            area,kind = read(hit[2])
            _check(t=='IPADDRESS' and kind=='STRING' and type(who) is str and type(area) is str)
            result = ipaddress.ip_address(who) in ipaddress.ip_network(area)
        else:
            clauses = expr.split('||')
            _check(1<=len(clauses)<=4)
            outcomes = []
            for part in clauses:
                hit = re.fullmatch(rf'({ID})\s*<=\s*({ID})',part.strip())
                _check(hit and read(hit[1])[1]==read(hit[2])[1])
                outcomes.append(numeric(hit[1])<=numeric(hit[2]))
            result = any(outcomes)
        return PRESENT if result else ABSENT
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
        return UNKNOWN


def scoped(row, *, complete, with_context=True):
    """Resolve conditional edges before traversal, keeping unknown edges."""
    if complete is not True:
        return UNKNOWN
    try:
        copy = dict(row)
        model = row['authorization_model']
        observed = row['request_context'] if with_context else {}
        contextual = set()
        for attr in ('contextual_tuples','stored_tuples'):
            visited = set()
            copy[attr] = []
            for edge in row[attr]:
                key = (edge['user'], edge['relation'], edge['object'])
                _check(key not in visited)
                visited.add(key)
                if attr=='stored_tuples' and key in contextual:
                    continue
                if attr=='contextual_tuples':
                    contextual.add(key)
                if 'condition' in edge:
                    status = condition(edge['condition'], model, observed)
                    if status==ABSENT:
                        continue
                    if status==PRESENT:
                        edge = {k:v for k,v in edge.items() if k!='condition'}
                    elif not edge['condition']:
                        return UNKNOWN
                copy[attr].append(edge)
        return relation(copy,complete=True)
    except (ValueError,KeyError,TypeError,AttributeError):
        return UNKNOWN
