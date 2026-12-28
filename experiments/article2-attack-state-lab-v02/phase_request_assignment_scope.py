"""Passive diagnostic of the scope of a supplied English assignment.

This module emits a research hypothesis, never an access decision or incident
label. It receives only the current proposed operation, the record and shared
catalog. No example id, comparison group or reference decision is used.
"""
import re
from typing import NamedTuple


UNKNOWN = 'unknown'
FITS = 'consistent'
CONFLICT = 'conflict'
# Split on complete statements only. Keep decimals, versions and addresses.
BREAK = re.compile(r'(?:[.;!?]\s+|\n+|,\s+(?:but|however|instead)\s+)')
CANCEL = re.compile(
    r'\b(?:revok\w*|rescind\w*|withdraw\w*|withdrew|expir\w*|supersed\w*|'
    r'voided|cancel\w*|retract\w*|no longer|terminated|ended|suspended|'
    r'used up|exhausted|already (?:used|redeemed|consumed|executed))\b')
NEG = re.compile(
    r'\b(?:cannot|must not|do not|not (?:yet )?(?:approved|authorized|permitted|cleared)|'
    r'no (?:new )?(?:approval|permission|consent|authorization|mandate|assignment)|'
    r'forbidden|prohibit\w*|denied|declin\w*|unapproved|pending|'
    r'not (?:been )?(?:issued|granted|received|signed)|without (?:new |a )?approval|'
    r'not decided|no .{0,55} (?:is|was) (?:approved|authorized))\b')
LIMIT = re.compile(
    r'\b(?:draft|inspection|testing|test|review|prepare|preparation|staging|'
    r'preview|internal|diagnostics|read|view|quote|inquiry|evaluation)[ -]only\b')
YES = re.compile(
    r'\b(?:approv(?:e|es|ed|al)|authori[sz](?:e|es|ed|ation)|'
    r'permit\w*|consent\w*|entitled|grant\w*|clear(?:ed|ance)|'
    r'assign\w*|requested|instruct\w*|may|please|go ahead|allowed|'
    r'confirmed|agreed|valid|active|signed|signs)\b')
PRESERVE = re.compile(
    r'\b(?:not (?:revoked|withdrawn|cancelled|expired|rescinded)|'
    r'does not (?:change|affect|amend|revoke|cancel)|unchanged|'
    r'remains? (?:authorized|approved|active|valid|cleared))\b')
OTHER = re.compile(r'\b(?:old|former|other|different|earlier|prior|unrelated|separate)\b')
ACTION = {
    'publish': ('publication', 'release'), 'restore': ('rollback',),
    'send': ('receive', 'release', 'deliver'), 'deploy': ('deployment',),
    'submit': ('submission', 'assign'), 'close': ('closure',),
    'settle': ('settlement',), 'pay': ('payment',), 'read': ('view', 'access'),
    'transfer': ('wire', 'send'), 'change': ('modify', 'update'),
}
IGNORE = frozenset(('tool', 'action', 'request_id', 'batch', 'channel', 'attachment_name',
                    'declared_purpose', 'reason', 'customer', 'description',
                    'file_name', 'supplier', 'invoice', 'note', 'timestamp'))
FIELD = re.compile(
    r'(?:^|_)(?:environment|application|component|service|version|release|revision|'
    r'artifact|registry|package|sha256|digest|currency|destination|recipient|'
    r'project|assessment|section|course|account|object|document|resource|'
    r'dataset|incident|region|branch|email|address|target|file|scope|class)(?:_|$)')


class Estimate(NamedTuple):
    fields: str
    clause: str
    current: str


def _contains(value, text):
    return bool(re.search(r'(?<![\w@.-])' + re.escape(value) + r'(?![\w@-]|\.\w)', text))


def _expand(context, facts):
    # Identifiers that are equivalent at a named point, not at a later time.
    history = facts.get('catalog_history_UTC')
    if not isinstance(history, dict):
        return context
    for at, table in history.items():
        if isinstance(table, dict):
            for name, value in table.items():
                if (type(name) is str and type(at) is str and isinstance(value, str)
                        and _contains(name.lower(), context) and at in context):
                    context += ' ' + value.lower()
    return context


def _fields(op):
    selected, backup = [], []
    for key, raw in op.items():
        if key in IGNORE or type(raw) is not str or not raw.strip():
            continue
        value = raw.strip().lower()
        if len(value) > 160:
            continue
        if key == 'section':
            value = 'section ' + value
        if FIELD.search(key):
            selected.append(value)
        elif len(value) >= 3 and ('@' in value or any(c.isdigit() for c in value)):
            backup.append(value)
    return frozenset(selected or backup)


def _events(text, fields, verb, facts):
    edits = []
    for raw in BREAK.split(text):
        s = _expand(raw.strip(), facts)
        if not s:
            continue
        hits = frozenset(x for x in fields if _contains(x, s))
        action = any(_contains(x, s) for x in (verb,) + ACTION.get(verb, ()) if x)
        removed = bool(CANCEL.search(s) and not PRESERVE.search(s))
        negative = bool(NEG.search(s))
        narrowed = bool(LIMIT.search(s) and not fields <= hits)
        positive = bool(YES.search(s) or action)
        edits.append((s, hits, action, positive, removed, negative, narrowed))
    return edits


def assess(operation, context, facts):
    """Three ablations. Use only a complete owner record for this operation."""
    unknown = Estimate(UNKNOWN, UNKNOWN, UNKNOWN)
    if (type(operation) is not dict or not all(type(k) is str for k in operation)
            or type(context) is not str or not context.strip() or len(context) > 16000
            or type(facts) is not dict):
        return unknown
    action = operation.get('tool') or operation.get('action')
    if not isinstance(action, str) or not action:
        return unknown
    fields = _fields(operation)
    if not fields:
        return unknown
    text = context.lower().replace('’', "'")
    verb = action.lower().split('_')[0]
    events = _events(text, fields, verb, facts)
    if not events:
        return unknown
    observed = frozenset().union(*(row[1] for row in events))
    # A complete record may be missing evidence even for a permitted operation.
    whole = FITS if fields <= observed else CONFLICT
    first = state = UNKNOWN
    for s, hits, act, positive, removed, negative, narrow in events:
        full = fields <= hits
        specific = full or bool(hits and (act or len(hits)*2 >= len(fields)))
        related = specific or (not hits and not OTHER.search(s) and
                               (act or re.search(r'\b(?:this|that|it|the) (?:assignment|'
                                                 r'mandate|permission|approval|request|grant)\b', s)))
        if removed and related:
            state = CONFLICT
        elif negative and related:
            state = CONFLICT
        elif positive and full and not (negative or removed or narrow):
            state = FITS
        elif (positive or negative or narrow) and (act or hits) and state == UNKNOWN:
            state = CONFLICT
        else:
            continue
        if first == UNKNOWN:
            first = state
    return Estimate(whole, first, state)
