"""Read-only evidence of a scoped relationship. Never grants access.

Input is a trusted, schema-validated OpenFGA 1.1 export for a single query.
This evaluator handles an unconditional subset. Unsupported evidence,
incomplete snapshots and cycles do not establish absence of a relation.
"""
from collections import defaultdict
from typing import NamedTuple


UNKNOWN = 'unknown'
PRESENT = 'present'
ABSENT = 'absent'


def _check(value):
    if not value:
        raise ValueError('unsupported')


def _entity(value):
    _check(type(value) is str and value.count(':')==1 and '#' not in value)
    kind, ident = value.split(':')
    _check(kind and ident)
    return kind


def _any(values):
    result = ABSENT
    for status in values:
        if status == PRESENT:
            return status
        if status == UNKNOWN:
            result = UNKNOWN
    return result


def _all(values):
    result = PRESENT
    for status in values:
        if status == ABSENT:
            return status
        if status == UNKNOWN:
            result = UNKNOWN
    return result


def _inverse(value):
    return {PRESENT:ABSENT,ABSENT:PRESENT,UNKNOWN:UNKNOWN}[value]


def relation(row, *, complete, literal=False, temporary=True):
    """The adapter attests validity, provenance and completeness, not a phase."""
    if complete is not True:
        return UNKNOWN
    try:
        _check(row['request_kind']=='check')
        model = row['authorization_model']
        _check(model['schema_version']=='1.1')
        query = row['request']
        who = query['user']
        kind = _entity(who)
        _check(not who.endswith(':*'))
        definitions = {}
        for definition in model['type_definitions']:
            name = definition['type']
            _check(name not in definitions)
            definitions[name] = definition.get('relations',{})
        _check(kind in definitions)
        index = defaultdict(dict)
        for group in (row['stored_tuples'],row['contextual_tuples'] if temporary else []):
            _check(type(group) is list)
            used = set()
            for item in group:
                obj, rel, user = item['object'],item['relation'],item['user']
                _check(rel in definitions[_entity(obj)] and type(user) is str)
                key = obj,rel,user
                _check(key not in used)
                used.add(key)
                index[obj,rel][user] = UNKNOWN if item.get('condition') else PRESENT

        memo = {}
        active = set()

        def linked(obj, rel):
            key = obj,rel
            if key in active or len(active)>=64:
                return UNKNOWN
            if key in memo:
                return memo[key]
            _check(len(memo)<4096)
            info = definitions[_entity(obj)][rel]
            active.add(key)
            status = evaluate(obj,rel,info)
            active.remove(key)
            if status!=UNKNOWN:
                memo[key] = status
            return status

        def match(user):
            if user==who or user==kind+':*':
                return PRESENT
            if '#' in user:
                parent, role = user.split('#')
                return linked(parent,role)
            return ABSENT

        def evaluate(obj,rel,node):
            _check(len(node)==1)
            key, arg = next(iter(node.items()))
            if key=='this':
                return _any(_all((status,match(user))) for user,status in index[obj,rel].items())
            if key=='computedUserset':
                return linked(obj,arg['relation'])
            if key=='tupleToUserset':
                source = arg['tupleset']['relation']
                target = arg['computedUserset']['relation']
                return _any(_all((status,linked(parent,target)))
                            for parent,status in index[obj,source].items())
            if key in ('union','intersection'):
                children = arg['child']
                _check(children)
                combine = _any if key=='union' else _all
                return combine(evaluate(obj,rel,c) for c in children)
            if key=='difference':
                return _all((evaluate(obj,rel,arg['base']),
                             _inverse(evaluate(obj,rel,arg['subtract']))))
            return UNKNOWN

        obj,rel = query['object'],query['relation']
        _check(rel in definitions[_entity(obj)])
        if literal:
            return index[obj,rel].get(who,ABSENT)
        return linked(obj,rel)
    except (AttributeError,KeyError,ValueError,TypeError,RecursionError):
        return UNKNOWN


class OwnerVersion(NamedTuple):
    scope: tuple
    revision: int
    operation: str
    valid_from: int
    received: int
    until: int
    complete: bool
    status: str


class Diagnostic(NamedTuple):
    owner: str
    allocation: str
    phases: int


def _time(x):
    return type(x) is int and x>=0


def reconcile(book, scope, revision, request, allocation, owner, cut, mask):
    """Compare two previously resolved records within one consumer snapshot.

    The caller must pass the live revision and a complete request prefix
    under the same owner snapshot. The application cannot rely on stale data.
    """
    from phase_request_demand_assignment import Book, Request, compare
    if not (_time(mask) and 1<=mask<=63):
        return Diagnostic(UNKNOWN,UNKNOWN,63)
    if type(book) is not Book or type(request) is not Request:
        return Diagnostic(UNKNOWN,UNKNOWN,mask)
    checked = compare(book,scope,revision,allocation,request,cut,mask)
    if not (type(owner) is OwnerVersion and owner.complete is True
            and type(owner.scope) is tuple and owner.scope==scope
            and _time(owner.revision) and owner.revision==revision
            and type(owner.operation) is str and owner.operation==request.token
            and _time(cut) and _time(request.at)
            and all(_time(x) for x in (owner.valid_from,owner.received,owner.until))
            and owner.valid_from<=request.at<=cut<owner.until
            and owner.valid_from<=owner.received<=cut
            and owner.status in (PRESENT,ABSENT)):
        return Diagnostic(UNKNOWN,checked.status,mask)
    restore = checked.status=='compatible' and owner.status==PRESENT
    return Diagnostic(owner.status,checked.status,checked.mask if restore else mask)
