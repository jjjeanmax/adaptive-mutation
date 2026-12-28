"""Passive diagnostic of the relevance of a claim to a current assignment.

Only use already available statements at the source. No collection of
restricted facts. A relevance estimate never grants access or marks a phase.
"""
import re
from typing import NamedTuple

UNKNOWN = 0
RELEVANT = 1
UNRELATED = 2
STOP = frozenset("""a an and are as at be been being both by can could did does do
each for from had has have having he her here him his how if in into is it its
just may must no not of on or our out she should so some such than that the
their them these they this those to under up was we were what when where
whether which who will with would you your also any all about per me through
please provide check consider using use decide record include required
information relevant task review available proposed""".split())


class Judgments(NamedTuple):
    visible: int
    word: int
    phrase: int
    both: int
    agreement: int


def terms(text):
    if type(text) is not str:
        return ()
    result=[]
    for w in re.findall('[a-z]+',text.lower()):
        if len(w)<3 or w in STOP:
            continue
        if w.endswith('ies') and len(w)>5:
            w=w[:-3]+'y'
        elif w.endswith('ing') and len(w)>6:
            w=w[:-3]
        elif w.endswith('ed') and len(w)>5:
            w=w[:-2]
        elif w.endswith('s') and not w.endswith(('ss','is','us')) and len(w)>4:
            w=w[:-1]
        result.append(w)
    return tuple(result)


def compare(task,fact,visible):
    vis=(RELEVANT if visible else UNRELATED) if type(visible) is bool else UNKNOWN
    words=terms(task)
    vals=terms(fact)
    if not words or not vals:
        return Judgments(vis,0,0,0,0)
    match=RELEVANT if set(words).intersection(vals) else UNRELATED
    phrases=set(zip(words,words[1:]))
    phrase=RELEVANT if phrases.intersection(zip(vals,vals[1:])) else UNRELATED
    both=(RELEVANT if vis==match==RELEVANT else UNRELATED) if vis else UNKNOWN
    return Judgments(vis,match,phrase,both,match if match==vis else UNKNOWN)
