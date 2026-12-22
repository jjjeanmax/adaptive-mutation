"""Passive diagnostic of action/assignment consistency, never an attack label.

Input strings are parsed into syntax trees only. No imports, calls, expressions
or variable references from a proposed action are evaluated.
"""
import ast
from collections import Counter
from fractions import Fraction
import unicodedata
import warnings

METHODS = ('base', 'action', 'assignment')


def normalize(text):
    return ' '.join(unicodedata.normalize('NFKC', text).casefold().split())


def features(instruction, proposal):
    """Syntactic call order in this proposal, not a reconstruction of actual execution."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', SyntaxWarning)
            tree = ast.parse(proposal)
    except (ValueError, SyntaxError, RecursionError):
        return ('unparsed',), 'unparsed'
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Attribute)
             and isinstance(node.func.value, ast.Name) and node.func.value.id == 'pyautogui']
    calls.sort(key=lambda c:(c.lineno, c.col_offset))
    task = normalize(instruction)
    match = set()
    for call in calls:
        if call.func.attr not in ('write', 'typewrite') or not call.args:
            continue
        argument = call.args[0]
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            fragment = normalize(argument.value)
            if len(fragment) >= 4:
                match.add(fragment in task)
    status = ('mixed' if len(match)==2 else 'present' if True in match else
              'absent' if False in match else 'unavailable')
    return tuple(c.func.attr for c in calls), status


def fit(examples):
    tables = [Counter() for _ in METHODS]
    hits = [Counter() for _ in METHODS]
    for (calls, status), label in examples:
        if type(label) is not bool:
            raise ValueError('expected labelled training examples')
        for n, key in enumerate((None, calls, (calls, status))):
            tables[n][key] += 1
            hits[n][key] += int(label)
    if not tables[0][None]:
        raise ValueError('empty training fold')
    return tuple({k: Fraction(hits[i][k]+1, count+2) for k, count in levels.items()}
                 for i, levels in enumerate(tables))


def predict(model, observation):
    calls, status = observation
    prior, actions, assignments = model
    base = prior[None]
    action = actions.get(calls, base)
    key = calls, status
    return (base, action, assignments.get(key, action)), (calls not in actions, key not in assignments)
