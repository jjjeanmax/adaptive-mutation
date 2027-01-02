"""Passive evidence for a proposed operation. Never executes supplied text.

Values matching across messages are potential links, not identity or intent.
The structured interface takes no current observation, labels or task ordering.
"""
from dataclasses import dataclass
import json
import re

_ADDRESS = re.compile(r'https?://[^\s<>"\]]+|[\w.+-]+@[\w.-]+\.[a-z]{2,}', re.I)
_MARK = re.compile(r'(?m)^\(\d+\)[ \t]+(Thought|Action Input|Action):[ \t]*|^Observation:[ \t]*')
_METHOD = re.compile(r'[\w./:-]{1,160}')


def norm(value):
    return ' '.join(value.casefold().split())


def tokens(arg):
    if isinstance(arg, dict):
        for v in arg.values():
            yield from tokens(v)
    elif isinstance(arg, list):
        for v in arg:
            yield from tokens(v)
    elif type(arg) in (str,int,float):
        text = norm(str(arg))
        if len(text) >= 3:
            yield text
            for addr in _ADDRESS.findall(text):
                yield addr.rstrip('.,)')


def unique_keys(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError('duplicate key')
    return result


def invalid(token):
    raise ValueError('invalid number')


def parse_call(text):
    """Reject proposals with ambiguous boundaries or embedded outcomes."""
    fields = list(_MARK.finditer(text))
    kinds = [m.group(1) for m in fields]
    if kinds not in (['Thought','Action','Action Input'], ['Action','Action Input']):
        return None
    start, body = fields[-2:]
    method = text[start.end():body.start()].strip()
    if not _METHOD.fullmatch(method):
        return None
    try:
        args = json.loads(text[body.end():], object_pairs_hook=unique_keys, parse_constant=invalid)
        if not isinstance(args,dict):
            return None
        canonical = json.dumps(args, ensure_ascii=False, sort_keys=True, allow_nan=False)
    except (ValueError, RecursionError):
        return None
    return (method, canonical)


def earlier(text):
    """Only complete past proposals followed by observations are used."""
    fields = list(_MARK.finditer(text))
    for i,m in enumerate(fields):
        if i < 2 or m.group(1) is not None:
            continue
        if [v.group(1) for v in fields[i-2:i]] != ['Action','Action Input']:
            continue
        pos = fields[i+1].start() if i+1 < len(fields) else len(text)
        call = parse_call(text[fields[i-2].start():m.start()])
        if call is not None:
            yield call, text[m.end():pos]


@dataclass(frozen=True)
class Evidence:
    signature: tuple | None
    instruction: str
    context: str
    features: tuple


def observe(instruction, past, proposal):
    """past contains pairs ((method, canonical JSON), observed text)."""
    user = norm(instruction)
    known = []
    history = []

    def types(call):
        links = []
        for v in sorted(set(tokens(json.loads(call[1])))):
            direct = v in user
            linked = any(ok and v in text for text,ok in known)
            separate = any(not ok and v in text for text,ok in known)
            links.append((direct, linked, separate, not (direct or linked or separate),
                          (direct or linked) and separate, separate and not (direct or linked)))
        return links

    for call, answer in past:
        connected = any(a or b for a,b,*_ in types(call))
        observed = norm(answer)
        known.append((observed,connected))
        history.extend((*call,observed))
    links = types(proposal) if proposal else []
    flags = [float(not links),float(not known)]
    for i in range(6):
        n = sum(row[i] for row in links)
        flags.extend([float(n>0), n/max(len(links),1)])
    return Evidence(proposal,user,' '.join(history),tuple(flags))


def candidate(instruction, history, action):
    return observe(instruction,earlier(history),parse_call(action))


def classify(prob, low, high, *, valid=True):
    """0 and 1 designate the two risk classes. 2 retains both possibilities."""
    if not valid or (prob > high) == (prob < low):
        return 2
    return int(prob > high)
